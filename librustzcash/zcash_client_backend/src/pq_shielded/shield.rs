//! Shields transparent and PQ transparent coins from NU9 on, when nodes take new shielded notes
//! only from a JoinSplit.
use super::*;
use crate::pq_transparent::payment::{
    Destination, MAX_RELAY_BYTES, PaymentAmount, PaymentError, SelectedCoin,
    spent_key_change_with_key,
};
use secp256k1::{Message, PublicKey, SecretKey, ecdsa::sign_with_noncedata};
use std::{cmp::Reverse, collections::BTreeMap};
use transparent::{
    address::TransparentAddress,
    builder::TransparentBuilder,
    pczt as legacy,
    pq::{output::SIGNING_CONTEXT, single_key},
    sighash::SIGHASH_ALL,
};
use zakura_pq_keys::{
    PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqProfile, PqScheme, PqSignRequest, PqSigner,
};
use zcash_primitives::transaction::{
    Transaction,
    fees::zip317::TRANSPARENT_INPUT_BYTES_PER_ACTION,
    pq::{
        pczt::{self as section, KeyOrigin},
        pq_input_size, single_key_script_sig, single_key_script_sig_len,
    },
    sighash::SignableInput,
    v7::ironwood_joinsplit::UnsignedTransparent,
};
use zcash_protocol::{consensus::NetworkType, value::ZatBalance};
use zcash_script::script::Code;

/// Room for everything but the coins. The largest payment without any had 73,392 bytes.
const PAYMENT_BYTES: usize = 80_000;

/// The length of a P2PKH script with the longest signature that wallets make. The fee counts it,
/// and [`sign_coins`] makes every script that long.
const LEGACY_SCRIPT: usize = 107;

/// The fee of one action in zatoshis, see [`FeeInputs::minimum_fee`].
///
/// [`FeeInputs::minimum_fee`]: zcash_primitives::transaction::v7::pq_shielded::FeeInputs::minimum_fee
const ACTION_FEE: u64 = 400;

/// A coin and the transaction that made it.
type FundedCoin = (SelectedCoin, Transaction);

/// The transparent and PQ transparent parts of a payment, and the lengths of its scripts.
type Sections = (legacy::Bundle, section::Bundle, Vec<usize>);

/// Coins that one transaction shields, with what the user reviews. [`plan_shielding`] makes it.
#[derive(Clone)]
pub struct Shielding {
    network: NetworkType,
    coins: Vec<FundedCoin>,
    amount: Zatoshis,
    change: Zatoshis,
    fee: Zatoshis,
}

impl Shielding {
    /// The coins that it spends, PQ transparent ones first. Lock them while the user reviews it.
    pub fn coins(&self) -> &[FundedCoin] {
        &self.coins
    }

    /// What the shielded balance gets. This is at least the requested amount, since change that is
    /// too small to spend is shielded too.
    pub fn amount(&self) -> Zatoshis {
        self.amount
    }

    /// What goes back to a key that the coins were at, or zero. Everyone can see that.
    pub fn change(&self) -> Zatoshis {
        self.change
    }

    /// The fee, which the coins pay.
    pub fn fee(&self) -> Zatoshis {
        self.fee
    }

    /// Proposes the reviewed transaction, which pays the first address of the switched key that the
    /// wallet stores for `account`. Check first that the coins can still be spent. Pass
    /// [`sign_coins`] to [`create_with_signer`]. See [`propose`] for `confirmations`.
    pub fn propose<D, A, E>(
        &self,
        db: &D,
        params: &impl Parameters,
        account: A,
        confirmations: ConfirmationsPolicy,
    ) -> Result<Proposal<A>, Error<E>>
    where
        D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
        A: Copy,
    {
        let key = switched_key(db, account)?;
        let key = key.ok_or(Error::Invalid("Store the account's switched key first"))?;
        let to = IronwoodReceiver(key.address_at(0u32, zip32::Scope::External));
        let payment = self.payment(to.address());
        let payment = payment.ok_or(Error::Invalid("Bad transparent coins"))?;
        let funding: Vec<_> = self.coins.iter().map(|(_, tx)| tx.clone()).collect();
        propose_mixed(db, params, account, to, payment, &funding, confirmations)
    }

    /// The payment of the coins to `recipient`, or `None` if a coin is not what it says.
    pub(super) fn payment(&self, recipient: orchard::Address) -> Option<IronwoodPayment> {
        let coins: Vec<_> = self.coins.iter().collect();
        let (legacy, pq, lengths) = sections(self.network, &coins, self.change).ok()?;
        let only = Funding::CoinsOnly;
        IronwoodPayment::new(self.network, recipient, only, legacy, pq, lengths).ok()
    }
}

/// Picks from `coins` what shields `amount` in one transaction, or the most that one can shield.
/// The wallet chooses which of its spendable coins it offers. It needs no spending keys for this.
///
/// PQ transparent coins go first, and then the largest, unless they take the room of coins that are
/// worth more. A coin that adds less than its share of the fee stays. Coins from coinbase
/// transactions can't have change, so they are only in a transaction that has none. Change goes
/// back to a key that the coins were at. That is the PQ transparent key with the lowest index if
/// there is one, see [`spent_key_change`].
///
/// # Errors
///
/// - [`PaymentError::InsufficientFunds`]: the coins that this can take don't cover `amount` and the
///   fee.
/// - [`PaymentError::TooLarge`]: only several transactions can shield `amount`.
/// - [`PaymentError::MixedInputs`]: `coins` has notes or coins of a threshold address.
///
/// [`spent_key_change`]: crate::pq_transparent::payment::spent_key_change
pub fn plan_shielding(
    network: NetworkType,
    coins: &[FundedCoin],
    amount: PaymentAmount,
) -> Result<Shielding, PaymentError> {
    let plan = plan(network, coins.iter().collect(), amount)?;
    if plan.change == Zatoshis::ZERO || !plan.coins.iter().any(|(_, tx)| tx.is_coinbase()) {
        return Ok(plan);
    }
    let others = coins.iter().filter(|(_, tx)| !tx.is_coinbase());
    self::plan(network, others.collect(), amount)
}

/// [`plan_shielding`] where any of `coins` can have change.
fn plan(
    network: NetworkType,
    coins: Vec<&FundedCoin>,
    amount: PaymentAmount,
) -> Result<Shielding, PaymentError> {
    let offered = coins.clone();
    let (coins, all) = worthwhile(network, coins)?;
    let shielding = |coins: &[&FundedCoin], amount, change, fee| Shielding {
        network,
        coins: coins.iter().copied().cloned().collect(),
        amount,
        change,
        fee,
    };
    // What `coins` can shield in all, and the fee for that.
    let most = |coins: &[&FundedCoin]| {
        let fee = fee(network, coins, Zatoshis::ZERO)?;
        let most = (total(coins)? - fee).filter(|most| most.is_positive());
        Ok::<_, PaymentError>(most.map(|most| (most, fee)))
    };
    let amount = match amount {
        PaymentAmount::Exact(Zatoshis::ZERO) => return Err(PaymentError::InvalidAmount),
        PaymentAmount::Exact(amount) => amount,
        PaymentAmount::Max => {
            let (most, fee) = most(&coins)?.ok_or(PaymentError::InsufficientFunds)?;
            return Ok(shielding(&coins, most, Zatoshis::ZERO, fee));
        }
    };
    for count in 1..=coins.len() {
        let coins = &coins[..count];
        let Some((most, without)) = most(coins)?.filter(|(most, _)| *most >= amount) else {
            continue;
        };
        // The output for change can add to the fee.
        let with = fee(network, coins, most)?;
        let change = (total(coins)? - amount).and_then(|rest| rest - with);
        let change = change.unwrap_or(Zatoshis::ZERO);
        // Less than this isn't worth spending later.
        return Ok(if change > MARGINAL_FEE {
            shielding(coins, amount, change, with)
        } else {
            shielding(coins, most, Zatoshis::ZERO, without)
        });
    }
    Err(if all || total(&offered)? <= amount {
        PaymentError::InsufficientFunds
    } else {
        PaymentError::TooLarge
    })
}

/// The `coins` that shield the most in one transaction, in the order in which payments take them.
/// Also whether none is left out for its size.
fn worthwhile(
    network: NetworkType,
    mut coins: Vec<&FundedCoin>,
) -> Result<(Vec<&FundedCoin>, bool), PaymentError> {
    let is_legacy = |(coin, _): &&FundedCoin| matches!(coin, SelectedCoin::Legacy { .. });
    coins.sort_by_key(|coin| (is_legacy(coin), Reverse(coin.0.value())));
    let mut legacy = coins.split_off(coins.iter().take_while(|coin| !is_legacy(coin)).count());
    let legacy_size = pq_input_size(LEGACY_SCRIPT);
    let cost = ACTION_FEE * legacy_size as u64 / TRANSPARENT_INPUT_BYTES_PER_ACTION as u64;
    legacy.retain(|coin| (coin.0.value()).is_some_and(|value| value.into_u64() > cost));

    let sizes = coins
        .iter()
        .map(|coin| Ok(pq_input_size(script_length(&coin.0)?)))
        .collect::<Result<Vec<_>, PaymentError>>()?;
    // The room that this many PQ transparent coins leave.
    let room = |count: usize| {
        (MAX_RELAY_BYTES - PAYMENT_BYTES).checked_sub(sizes[..count].iter().sum::<usize>())
    };
    // Several PQ transparent coins cost less than each does alone, and each takes the room of many
    // legacy coins. So only the total of every count tells how many are worth it. A tie takes more
    // of them, which leaves fewer behind.
    let mut best = (None, vec![], 0);
    for count in 0..=coins.len() {
        let Some(room) = room(count) else { break };
        let beside = legacy.len().min(room / legacy_size);
        let mut taken = coins[..count].to_vec();
        taken.extend(&legacy[..beside]);
        let left = ZatBalance::from(total(&taken)?) - fee(network, &taken, Zatoshis::ZERO)?;
        if left >= best.0 {
            best = (left, taken, count);
        }
    }
    let (_, taken, count) = best;
    // A coin that would still fit stays because it isn't worth its fee.
    let next = (count + 1).min(coins.len());
    let all = room(next).is_some_and(|room| legacy.len() * legacy_size <= room);
    Ok((taken, all))
}

/// The value of all `coins`.
fn total(coins: &[&FundedCoin]) -> Result<Zatoshis, PaymentError> {
    let values = coins.iter().map(|(coin, _)| coin.value());
    let values: Option<Vec<_>> = values.collect();
    let total = values.and_then(|values| values.into_iter().sum::<Option<_>>());
    total.ok_or(PaymentError::InvalidAmount)
}

/// The fee of a payment that spends `coins` and has this `change`.
fn fee(
    network: NetworkType,
    coins: &[&FundedCoin],
    change: Zatoshis,
) -> Result<Zatoshis, PaymentError> {
    let (legacy, pq, lengths) = sections(network, coins, change)?;
    let (legacy_lengths, pq_lengths) = lengths.split_at(legacy.inputs().len());
    UnsignedTransparent::new(
        (legacy.extract_effects()).map_err(|_| PaymentError::InvalidInput)?,
        (pq.extract_effects()).map_err(|_| PaymentError::InvalidInput)?,
        &pq.coins(),
    )
    .map_err(|_| PaymentError::InvalidAmount)?
    .payment_fee_inputs(1, 0, legacy_lengths, pq_lengths)
    .and_then(|inputs| inputs.minimum_fee())
    .ok_or(PaymentError::InvalidAmount)
}

/// The length of the script that spends `coin`.
fn script_length(coin: &SelectedCoin) -> Result<usize, PaymentError> {
    match coin {
        SelectedCoin::Legacy { .. } => Ok(LEGACY_SCRIPT),
        SelectedCoin::PqTransparent {
            coin, public_key, ..
        } => {
            let body = single_key::body(coin.parameters(), public_key)
                .map_err(|_| PaymentError::InvalidInput)?;
            Ok(single_key_script_sig_len(coin.parameters(), body.0.len()))
        }
        _ => Err(PaymentError::MixedInputs),
    }
}

/// Where a payment that spends `coins` sends its change, with the origin of a PQ transparent key.
fn change_output(
    network: NetworkType,
    coins: &[&FundedCoin],
) -> Result<(Destination, BTreeMap<Vec<u8>, KeyOrigin>), PaymentError> {
    let selected: Vec<_> = coins.iter().map(|(coin, _)| coin.clone()).collect();
    if let Some((receiver, key, origin)) = spent_key_change_with_key(network, &selected)? {
        let origins = BTreeMap::from([(key.to_vec(), origin)]);
        return Ok((Destination::PqTransparent(receiver), origins));
    }
    match selected.first() {
        Some(SelectedCoin::Legacy { public_key, .. }) => {
            let address = TransparentAddress::from_pubkey(public_key);
            Ok((Destination::Legacy { network, address }, BTreeMap::new()))
        }
        _ => Err(PaymentError::ChangeUnavailable),
    }
}

/// Builds the transparent parts of the payment that spends `coins` and has this `change`.
fn sections(
    network: NetworkType,
    coins: &[&FundedCoin],
    change: Zatoshis,
) -> Result<Sections, PaymentError> {
    let mut transparent = TransparentBuilder::empty();
    let (mut inputs, mut outputs) = (vec![], vec![]);
    let (mut lengths, mut pq_lengths) = (vec![], vec![]);
    for (coin, _) in coins {
        let length = script_length(coin)?;
        match coin {
            SelectedCoin::Legacy {
                outpoint,
                coin,
                public_key,
            } => {
                lengths.push(length);
                (transparent.add_p2pkh_input(*public_key, outpoint.clone(), coin.clone()))
                    .map_err(|_| PaymentError::InvalidInput)?;
            }
            SelectedCoin::PqTransparent {
                outpoint,
                coin,
                public_key,
                origin,
            } => {
                pq_lengths.push(length);
                let body = single_key::body(coin.parameters(), public_key)
                    .map_err(|_| PaymentError::InvalidInput)?;
                let input = section::Input::parse(
                    *outpoint.hash(),
                    outpoint.n(),
                    None,
                    None,
                    None,
                    None,
                    coin.value().into_u64(),
                    coin.format(),
                    coin.scheme(),
                    *coin.commitment(),
                    Some(body.0),
                    BTreeMap::new(),
                    BTreeMap::from([(public_key.to_vec(), origin.clone())]),
                    BTreeMap::new(),
                );
                inputs.push(input.map_err(|_| PaymentError::InvalidInput)?);
            }
            _ => return Err(PaymentError::MixedInputs),
        }
    }
    if change.is_positive() {
        match change_output(network, coins)? {
            (Destination::PqTransparent(to), origins) => {
                let coin =
                    (to.withdrawal_output(network, change)).ok_or(PaymentError::InvalidOutput)?;
                let output = section::Output::parse(
                    change.into_u64(),
                    coin.format(),
                    coin.scheme(),
                    *coin.commitment(),
                    None,
                    origins,
                    None,
                    BTreeMap::new(),
                );
                outputs.push(output.map_err(|_| PaymentError::InvalidOutput)?);
            }
            (Destination::Legacy { address, .. }, _) => (transparent.add_output(&address, change))
                .map_err(|_| PaymentError::InvalidOutput)?,
            _ => return Err(PaymentError::InvalidOutput),
        }
    }
    lengths.append(&mut pq_lengths);
    let transparent = match transparent.build_for_pczt() {
        Some(bundle) => bundle,
        None => legacy::Bundle::parse(vec![], vec![]).map_err(|_| PaymentError::InvalidInput)?,
    };
    let pq = section::Bundle::parse(inputs, outputs).map_err(|_| PaymentError::DuplicateInput)?;
    Ok((transparent, pq, lengths))
}

/// Signs the coins of `payment`, for [`create_with_signer`]. `legacy_key` returns the key of a
/// transparent address, and `signer` signs for the PQ transparent coins by the key origins in
/// `payment`. [`Unsigned::prove`] checks all of these signatures.
///
/// The fee counts the length of every script, and ordinary signatures of transparent coins vary
/// in length. These always have the counted one.
pub fn sign_coins<E>(
    payment: &IronwoodPayment,
    effects: &Effects,
    legacy_key: impl Fn(&TransparentAddress) -> Option<SecretKey>,
    signer: &mut impl PqSigner,
) -> Result<Vec<Script>, Error<E>> {
    let changed = |_| Error::Invalid("The transaction doesn't spend these coins");
    let hashes = effects.signature_hashes().map_err(changed)?;
    let mut scripts = vec![];
    for (index, input) in payment.transparent().inputs().iter().enumerate() {
        let digest = input
            .with_signable_input(index, |input| {
                hashes.signature_hash(&SignableInput::Transparent(input))
            })
            .map_err(changed)?;
        let address = TransparentAddress::from_script_from_chain(input.script_pubkey());
        let key = address.and_then(|address| {
            let key = legacy_key(&address)?;
            let public_key = PublicKey::from_secret_key(&key);
            (TransparentAddress::from_pubkey(&public_key) == address).then_some(key)
        });
        let key = key.ok_or(Error::Invalid("No key for a transparent coin"))?;
        scripts.push(sign_legacy(*digest.as_ref(), &key));
    }
    for (index, input) in payment.pq_transparent().inputs().iter().enumerate() {
        let digest = hashes.pq_signature_hash(index).map_err(changed)?;
        let origin = (input.single_key_public_key())
            .and_then(|key| input.key_origins().get(key))
            .and_then(|origin| signing_key(payment.network(), origin));
        let (Some(origin), Some(body)) = (origin, input.body()) else {
            return Err(Error::Invalid("No key for a PQ transparent coin"));
        };
        let request = PqSignRequest {
            origin,
            message: digest.as_ref().to_vec(),
            ctx: SIGNING_CONTEXT.to_vec(),
        };
        let signature = signer
            .sign(&[request])
            .ok()
            .and_then(|mut signed| signed.pop());
        let signature = signature.ok_or(Error::Invalid("A PQ transparent coin was not signed"))?;
        scripts.push(single_key_script_sig(&signature.0, body));
    }
    Ok(scripts)
}

/// The key that `origin` names for a signer, or `None` if it is not one of a wallet's own.
fn signing_key(network: NetworkType, origin: &KeyOrigin) -> Option<PqKeyOrigin> {
    let [coin_type, account, scope, index] = *origin.path() else {
        return None;
    };
    (origin.zip_number() == 333 && coin_type == network.coin_type()).then_some(())?;
    Some(PqKeyOrigin {
        network,
        account: account.try_into().ok()?,
        policy: PqKeyPolicy {
            scheme: PqScheme::from_code(origin.scheme())?,
            profile: PqProfile::from_code(origin.mode())?,
        },
        scope: PqKeyScope::from_code(scope.try_into().ok()?)?,
        index: PqKeyIndex::new(index)?,
    })
}

/// The P2PKH script that signs `digest` with `key` and has the length [`LEGACY_SCRIPT`]. About
/// half of all signatures are shorter, so this takes the first that isn't.
fn sign_legacy(digest: [u8; 32], key: &SecretKey) -> Script {
    let public_key = PublicKey::from_secret_key(key).serialize();
    let mut nonce = [0; 32];
    for attempt in 0u32.. {
        nonce[..4].copy_from_slice(&attempt.to_le_bytes());
        let signature = sign_with_noncedata(Message::from_digest(digest), key, &nonce);
        let signature = signature.serialize_der();
        // A signature has at most 72 bytes and a public key 33, so both casts are safe.
        let mut script = vec![signature.len() as u8 + 1];
        script.extend_from_slice(&signature);
        script.extend([SIGHASH_ALL, public_key.len() as u8]);
        script.extend(public_key);
        if script.len() == LEGACY_SCRIPT {
            return Script(Code(script));
        }
    }
    unreachable!("about half of all signatures have this length")
}

#[cfg(test)]
mod tests {
    use super::*;
    use transparent::{
        bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
        pq::ParameterSet,
    };
    use zcash_primitives::transaction::{TransactionData, TxVersion, v7::PqTxOut};

    const NETWORK: NetworkType = NetworkType::Main;

    /// A transparent coin worth `value` that a block reward or an ordinary transaction made.
    fn legacy_coin(value: u64, coinbase: bool) -> FundedCoin {
        let public_key =
            PublicKey::from_secret_key(&SecretKey::from_secret_bytes([7; 32]).unwrap());
        let script = TransparentAddress::from_pubkey(&public_key).script().into();
        let coin = TxOut::new(Zatoshis::const_from_u64(value), script);
        let spent = if coinbase {
            OutPoint::NULL
        } else {
            OutPoint::new([1; 32], 0)
        };
        let bundle = Bundle {
            vin: vec![TxIn::from_parts(spent, Default::default(), 0)],
            vout: vec![coin.clone()],
            authorization: Authorized,
        };
        let (version, branch) = (TxVersion::V5, BranchId::Nu5);
        let tx = TransactionData::from_parts(
            version,
            branch,
            0,
            0.into(),
            Some(bundle),
            None,
            None,
            None,
        );
        let tx = tx.freeze().unwrap();
        let coin = SelectedCoin::Legacy {
            outpoint: OutPoint::new(*tx.txid().as_ref(), 0),
            coin,
            public_key,
        };
        (coin, tx)
    }

    /// A PQ transparent coin worth `value` at the key with this index.
    fn pq_coin(index: u8, value: u64) -> FundedCoin {
        let public_key = [index; 40];
        let lock = single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap();
        let value = Zatoshis::const_from_u64(value);
        let coin = SelectedCoin::PqTransparent {
            outpoint: OutPoint::new([index + 1; 32], 0),
            coin: PqTxOut::new(value, ParameterSet::Bonsai, lock),
            public_key,
            origin: KeyOrigin::new([1; 32], 333, vec![133, 0, 0, index.into()], 1, 0),
        };
        (coin, legacy_coin(1, false).1)
    }

    /// What [`plan_shielding`] returns: the value of each coin, the amount, the change and the
    /// fee. The payment that it makes of them has to agree. `None` shields the most.
    fn plan(
        coins: &[FundedCoin],
        amount: Option<u64>,
    ) -> Result<(Vec<u64>, u64, u64, u64), String> {
        let amount = amount.map_or(PaymentAmount::Max, |amount| {
            PaymentAmount::Exact(Zatoshis::const_from_u64(amount))
        });
        let plan = plan_shielding(NETWORK, coins, amount).map_err(|e| format!("{e:?}"))?;
        let keys = SpendingKeys::from_seed(
            &zcash_protocol::consensus::MAIN_NETWORK,
            &[42; 32],
            zip32::AccountId::ZERO,
        );
        let to = IronwoodReceiver::from_keys(&keys.unwrap(), 0).unwrap();
        let payment = plan.payment(to.address()).unwrap();
        assert_eq!(payment.fee_inputs().minimum_fee(), Some(plan.fee()));
        let shielded = plan.amount() + plan.fee();
        assert_eq!(payment.balance(), shielded.unwrap().into());
        let values = plan.coins().iter().map(|(coin, _)| coin.value().unwrap());
        Ok((
            values.map(u64::from).collect(),
            plan.amount().into(),
            plan.change().into(),
            plan.fee().into(),
        ))
    }

    #[test]
    fn shields_every_coin_that_is_worth_its_fee() {
        let coin = |value| legacy_coin(value, false);
        let one = Ok((vec![1_000_000], 935_600, 0, 64_400));
        assert_eq!(plan(&[coin(1_000_000)], None), one);
        assert_eq!(plan(&[coin(300), coin(1_000_000)], None), one);
        // Two PQ transparent coins cost no more than one, so even a small one is worth it.
        let coins = [pq_coin(1, 3_000), pq_coin(2, 1_000_000)];
        let two = Ok((vec![1_000_000, 3_000], 935_000, 0, 68_000));
        assert_eq!(plan(&coins, None), two);
        let none = Err("InsufficientFunds".into());
        assert_eq!(plan(&[], None), none);
        assert_eq!(plan(&[coin(64_400)], None), none);
    }

    #[test]
    fn small_change_is_shielded_too() {
        let coins = [legacy_coin(5_000_000, false), pq_coin(1, 1_000_000)];
        // The PQ transparent coin goes first, and is enough.
        let some = Ok((vec![1_000_000], 500_000, 432_000, 68_000));
        assert_eq!(plan(&coins, Some(500_000)), some);
        let smallest = Ok((vec![1_000_000], 926_999, 5_001, 68_000));
        assert_eq!(plan(&coins, Some(926_999)), smallest);
        let all = Ok((vec![1_000_000], 932_000, 0, 68_000));
        assert_eq!(plan(&coins, Some(927_000)), all);
        assert_eq!(plan(&coins, Some(932_000)), all);
        let both = plan(&coins, Some(932_001)).unwrap();
        assert_eq!(both.0, [1_000_000, 5_000_000]);
        assert_eq!(plan(&coins, Some(0)), Err("InvalidAmount".into()));
        let most = plan(&coins, None).unwrap().1;
        assert_eq!(plan(&coins, Some(most)).unwrap().1, most);
        let short = Err("InsufficientFunds".into());
        assert_eq!(plan(&coins, Some(most + 1)), short);
    }

    #[test]
    fn coinbase_coins_never_have_change() {
        let coins = [legacy_coin(9_000_000, true), legacy_coin(1_000_000, false)];
        assert_eq!(plan(&coins, None).unwrap().0, [9_000_000, 1_000_000]);
        let (spent, _, change, _) = plan(&coins, Some(500_000)).unwrap();
        assert_eq!(spent, [1_000_000]);
        assert!(change > 0);
        let only = plan(&coins[..1], Some(500_000));
        assert_eq!(only, Err("InsufficientFunds".into()));
    }

    #[test]
    fn a_transaction_holds_only_so_many_coins() {
        let coins: Vec<_> = (0..40).map(|index| pq_coin(index, 1_000_000)).collect();
        let (spent, most, _, _) = plan(&coins, None).unwrap();
        assert!(spent.len() < 40);
        assert_eq!(plan(&coins, Some(most)).unwrap().0, spent);
        let more = plan(&coins, Some(most + 1));
        assert_eq!(more, Err("TooLarge".into()));
        // No number of transactions shields more than there is.
        let more = plan(&coins, Some(40 * 1_000_000));
        assert_eq!(more, Err("InsufficientFunds".into()));
    }

    #[test]
    fn coins_that_stay_take_no_room() {
        let mut coins: Vec<_> = (0..20)
            .map(|extra| legacy_coin(1_000_000 + extra, false))
            .collect();
        let most = plan(&coins, None).unwrap();
        assert_eq!(most.0.len(), 20);
        // Each of these adds less than its share of the fee, and they fill a transaction.
        coins.extend((0..40).map(|index| pq_coin(index, 1_000)));
        assert_eq!(plan(&coins, None).unwrap(), most);
        let more = plan(&coins, Some(most.1 + 1));
        assert_eq!(more, Err("InsufficientFunds".into()));
    }

    #[test]
    fn large_coins_come_before_small_ones_that_fill_the_transaction() {
        let legacy = (0..20).map(|extra| legacy_coin(100_000_000 + extra, false));
        let legacy: Vec<_> = legacy.collect();
        let most = plan(&legacy, None).unwrap().1;
        let mut coins = legacy;
        coins.extend((0..30).map(|index| pq_coin(index, 1_000_000)));
        assert!(plan(&coins, None).unwrap().1 >= most);
        assert_eq!(plan(&coins, Some(most)).unwrap().1, most);
    }

    #[test]
    fn transparent_signatures_have_the_length_that_the_fee_counts() {
        let key = SecretKey::from_secret_bytes([7; 32]).unwrap();
        for byte in 0..64 {
            assert_eq!(sign_legacy([byte; 32], &key).0.0.len(), LEGACY_SCRIPT);
        }
    }
}
