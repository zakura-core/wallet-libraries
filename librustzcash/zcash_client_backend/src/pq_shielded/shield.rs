//! Moves value between transparent or PQ transparent coins and shielded notes from NU9 on, when
//! nodes take new notes only from a JoinSplit.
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
        pczt::{self as section, KeyOrigin, SHARED_AUTHORIZATION_KEY, SHARED_AUTHORIZATION_VALUE},
        pq_input_size, single_key_script_sig, single_key_script_sig_len,
    },
    sighash::SignableInput,
    v7::{PqSighashVariant, ironwood_joinsplit::UnsignedTransparent},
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

/// The most coins that share a signature in one transaction. They take little room, but a device
/// has to check each.
const SHARED_COINS: usize = 100;

/// The most coins that a Keystone signs for at once. It shows the address of each.
pub(super) const KEYSTONE_COINS: usize = 40;

/// Who signs for the coins that a transaction shields. That limits how many it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinSigner {
    /// The wallet itself, with [`sign_coins`].
    Software,
    /// A Keystone, see [`draft`].
    Keystone,
}

impl CoinSigner {
    /// The most coins that one transaction takes, and the most bytes for them.
    fn room(self) -> (usize, usize) {
        match self {
            Self::Software => (usize::MAX, MAX_RELAY_BYTES - PAYMENT_BYTES),
            // Its answer has up to 64 KiB, and the signature of the payment takes 9,000 bytes.
            Self::Keystone => (KEYSTONE_COINS, 56_000),
        }
    }
}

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

    /// Proposes the reviewed transaction, which spends coins of `account`. It shields them for the
    /// account, with the switched key that the wallet stores, or makes a `payment` of up to
    /// [`Self::amount`] to a shielded address. The account gets what little that leaves shielded.
    ///
    /// Check first that the coins can still be spent. Pass [`sign_coins`] to
    /// [`create_with_signer`]. See [`propose`] for `confirmations`.
    pub fn propose<D, A, E>(
        &self,
        db: &D,
        params: &impl Parameters,
        account: A,
        payment: Option<Payment>,
        confirmations: ConfirmationsPolicy,
    ) -> Result<Proposal<A>, Error<E>>
    where
        D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
        A: Copy,
    {
        let key = switched_key(db, account)?
            .ok_or(Error::Invalid("Store the account's switched key first"))?;
        let request = Request::IronwoodPayment(payment.into_iter().collect());
        self.propose_with(db, params, account, request, &key, confirmations)
    }

    /// Like [`Self::propose`], for an account that keeps its existing keys, see
    /// [`Request::ExistingKeyPayment`]. What it shields for the account goes to the change address of
    /// these.
    pub fn propose_to_existing_key<D, A, E>(
        &self,
        db: &D,
        params: &impl Parameters,
        account: A,
        payment: Option<Payment>,
        confirmations: ConfirmationsPolicy,
    ) -> Result<Proposal<A>, Error<E>>
    where
        D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
        A: Copy,
    {
        let key = existing_key(db, account)?;
        let request = Request::ExistingKeyPayment(payment.into_iter().collect());
        self.propose_with(db, params, account, request, &key, confirmations)
    }

    /// Proposes `request`, which shields what it leaves the account at the change address of `key`.
    fn propose_with<D, A, E>(
        &self,
        db: &D,
        params: &impl Parameters,
        account: A,
        request: Request,
        key: &FullViewingKey,
        confirmations: ConfirmationsPolicy,
    ) -> Result<Proposal<A>, Error<E>>
    where
        D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
        A: Copy,
    {
        if self.network != params.network_type() {
            return Err(Error::Invalid("Wrong payment network"));
        }
        let coins = self.payment(change_address(key));
        let coins = coins.ok_or(Error::Invalid("Bad transparent coins"))?;
        let funding: Vec<_> = self.coins.iter().map(|(_, tx)| tx.clone()).collect();
        coins
            .verify_spent_coins(&funding)
            .map_err(|_| Error::Invalid("Coins do not match the funding transactions"))?;
        let coins = Some(Arc::new(coins));
        propose_inner(db, params, account, request, coins, confirmations.into())
    }

    /// The transparent part of the transaction, which leaves the rest to `change`, or `None` if a
    /// coin is not what it says.
    pub(super) fn payment(&self, change: orchard::Address) -> Option<IronwoodPayment> {
        let coins: Vec<_> = self.coins.iter().collect();
        let (legacy, pq, lengths) = sections(self.network, &coins, self.change).ok()?;
        let only = Funding::CoinsOnly;
        IronwoodPayment::new(self.network, change, only, legacy, pq, lengths).ok()
    }
}

/// The transparent part of a payment of `amount` to `to` from notes, which leaves the rest to
/// `change`. `None` if `to` is no transparent or PQ transparent address of this network.
pub(super) fn pay_from_notes(
    network: NetworkType,
    to: &Destination,
    amount: Zatoshis,
    change: orchard::Address,
) -> Option<IronwoodPayment> {
    let (legacy, pq) = parts(network, &[], Some((to, BTreeMap::new(), amount))).ok()?;
    IronwoodPayment::new(network, change, Funding::WithNotes, legacy, pq, vec![]).ok()
}

/// Picks from `coins` what shields `amount` in one transaction, or the most that one can shield if
/// this `signer` signs for them. The wallet chooses which of its spendable coins it offers. It needs
/// no spending keys for this.
///
/// PQ transparent coins go first, and then the largest, unless they take the room of coins that are
/// worth more. One signature spends all the PQ transparent coins of a key if there are no others, so
/// that is preferred where it shields more. A coin that adds less than its share of the fee stays.
/// Coins from coinbase transactions can't have change, so they are only in a transaction that has
/// none. Change goes back to a key that the coins were at. That is the PQ transparent key with the
/// lowest index if there is one, see [`spent_key_change`].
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
    signer: CoinSigner,
) -> Result<Shielding, PaymentError> {
    let plan = plan(network, coins.iter().collect(), amount, signer)?;
    if plan.change == Zatoshis::ZERO || !plan.coins.iter().any(|(_, tx)| tx.is_coinbase()) {
        return Ok(plan);
    }
    let others = coins.iter().filter(|(_, tx)| !tx.is_coinbase());
    self::plan(network, others.collect(), amount, signer)
}

/// [`plan_shielding`] where any of `coins` can have change.
fn plan(
    network: NetworkType,
    coins: Vec<&FundedCoin>,
    amount: PaymentAmount,
    signer: CoinSigner,
) -> Result<Shielding, PaymentError> {
    let offered = coins.clone();
    let (coins, all) = worthwhile(network, coins, signer)?;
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
    // If these can shield nothing, no others can.
    let nothing = most(&coins)?.is_none();
    Err(if all || nothing || total(&offered)? <= amount {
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
    signer: CoinSigner,
) -> Result<(Vec<&FundedCoin>, bool), PaymentError> {
    let (most_coins, most_bytes) = signer.room();
    let is_legacy = |(coin, _): &&FundedCoin| matches!(coin, SelectedCoin::Legacy { .. });
    coins.sort_by_key(|coin| (is_legacy(coin), Reverse(coin.0.value())));
    let mut legacy = coins.split_off(coins.iter().take_while(|coin| !is_legacy(coin)).count());
    let legacy_size = pq_input_size(LEGACY_SCRIPT);
    // Whether a coin that adds this many bytes is worth its share of the fee.
    let covers = |coin: &FundedCoin, size: usize| {
        let cost = ACTION_FEE * size as u64 / TRANSPARENT_INPUT_BYTES_PER_ACTION as u64;
        (coin.0.value()).is_some_and(|value| value.into_u64() > cost)
    };
    legacy.retain(|coin| covers(coin, legacy_size));

    let sizes = coins
        .iter()
        .map(|coin| Ok(pq_input_size(script_length(&coin.0)?)))
        .collect::<Result<Vec<_>, PaymentError>>()?;
    // How many legacy coins fit beside this many PQ transparent ones.
    let beside = |count: usize| {
        let bytes = most_bytes.checked_sub(sizes[..count].iter().sum::<usize>())?;
        Some(most_coins.checked_sub(count)?.min(bytes / legacy_size))
    };
    // Several PQ transparent coins cost less than each does alone, and each takes the room of many
    // legacy coins. So only the total of every count tells how many are worth it. A tie takes more
    // of them, which leaves fewer behind.
    let mut best = (None, vec![], 0);
    for count in 0..=coins.len() {
        let Some(beside) = beside(count) else { break };
        let mut taken = coins[..count].to_vec();
        taken.extend(&legacy[..beside.min(legacy.len())]);
        let left = ZatBalance::from(total(&taken)?) - fee(network, &taken, Zatoshis::ZERO)?;
        if left >= best.0 {
            best = (left, taken, count);
        }
    }
    let (left, taken, count) = best;
    // The coins of the first key that are worth what one adds beside another's signature.
    let worth: Vec<_> = (coins.iter().copied())
        .filter(|coin| covers(coin, pq_input_size(0)))
        .collect();
    let mut shared = worth.clone();
    shared.retain(|coin| share_signature(&[worth[0], *coin]));
    shared.truncate(SHARED_COINS.min(most_coins));
    if share_signature(&shared)
        && ZatBalance::from(total(&shared)?) - fee(network, &shared, Zatoshis::ZERO)? >= left
    {
        let all = shared.len() == worth.len() && legacy.is_empty();
        return Ok((shared, all));
    }
    // A coin that would still fit stays because it isn't worth its fee.
    let next = (count + 1).min(coins.len());
    let all = beside(next).is_some_and(|beside| legacy.len() <= beside);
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

/// Whether one signature spends all of `coins`. Nodes take that for several PQ transparent coins of
/// one key, if there are no others.
fn share_signature(coins: &[&FundedCoin]) -> bool {
    let mut keys = coins.iter().map(|(coin, _)| match coin {
        SelectedCoin::PqTransparent { public_key, .. } => Some(public_key),
        _ => None,
    });
    let first = keys.next().flatten();
    coins.len() > 1 && first.is_some() && keys.all(|key| key == first)
}

/// The length of the script that spends `coin` with a signature of its own.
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
    let shared = share_signature(coins);
    let (mut lengths, mut pq_lengths) = (vec![], vec![]);
    for (coin, _) in coins {
        match coin {
            SelectedCoin::Legacy { .. } => lengths.push(script_length(coin)?),
            _ if shared && !pq_lengths.is_empty() => pq_lengths.push(0),
            _ => pq_lengths.push(script_length(coin)?),
        }
    }
    lengths.append(&mut pq_lengths);
    let output = change
        .is_positive()
        .then(|| change_output(network, coins))
        .transpose()?;
    let output = (output.as_ref()).map(|(to, origins)| (to, origins.clone(), change));
    let (legacy, pq) = parts(network, coins, output)?;
    Ok((legacy, pq, lengths))
}

/// What a transaction pays to a transparent or PQ transparent address, with the origin of the key
/// if it is the account's own.
type CoinOutput<'a> = (&'a Destination, BTreeMap<Vec<u8>, KeyOrigin>, Zatoshis);

/// The transparent and PQ transparent parts of a transaction that spends `coins` and makes this
/// `output`.
fn parts(
    network: NetworkType,
    coins: &[&FundedCoin],
    output: Option<CoinOutput<'_>>,
) -> Result<(legacy::Bundle, section::Bundle), PaymentError> {
    let mut transparent = TransparentBuilder::empty();
    let (mut inputs, mut outputs) = (vec![], vec![]);
    let marker = share_signature(coins).then(|| {
        let value = SHARED_AUTHORIZATION_VALUE.to_vec();
        (SHARED_AUTHORIZATION_KEY.into(), value)
    });
    for (coin, _) in coins {
        match coin {
            SelectedCoin::Legacy {
                outpoint,
                coin,
                public_key,
            } => (transparent.add_p2pkh_input(*public_key, outpoint.clone(), coin.clone()))
                .map_err(|_| PaymentError::InvalidInput)?,
            SelectedCoin::PqTransparent {
                outpoint,
                coin,
                public_key,
                origin,
            } => {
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
                    marker.iter().cloned().collect(),
                );
                inputs.push(input.map_err(|_| PaymentError::InvalidInput)?);
            }
            _ => return Err(PaymentError::MixedInputs),
        }
    }
    match output {
        Some((Destination::PqTransparent(to), origins, value)) => {
            let coin = (to.withdrawal_output(network, value)).ok_or(PaymentError::InvalidOutput)?;
            let output = section::Output::parse(
                value.into_u64(),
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
        Some((Destination::Legacy { address, .. }, _, value)) => {
            (transparent.add_output(address, value)).map_err(|_| PaymentError::InvalidOutput)?
        }
        Some(_) => return Err(PaymentError::InvalidOutput),
        None => (),
    }
    let transparent = match transparent.build_for_pczt() {
        Some(bundle) => bundle,
        None => legacy::Bundle::parse(vec![], vec![]).map_err(|_| PaymentError::InvalidInput)?,
    };
    let pq = section::Bundle::parse(inputs, outputs).map_err(|_| PaymentError::DuplicateInput)?;
    Ok((transparent, pq))
}

/// Signs the coins of `payment`, for [`create_with_signer`]. `legacy_key` returns the key of a
/// transparent address, and `signer` signs for the PQ transparent coins by the key origins in
/// `payment`. [`Unsigned::prove`] checks all of these signatures.
///
/// The fee counts the length of every script, and ordinary signatures of transparent coins vary
/// in length. These always have the counted one. PQ transparent coins that share a signature have it
/// in the script of the first.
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
    let shared = payment.pq_transparent().sighash_variant();
    let shared = matches!(shared, Ok(PqSighashVariant::Shared));
    for (index, input) in payment.pq_transparent().inputs().iter().enumerate() {
        if shared && index > 0 {
            scripts.push(Script(Code(vec![])));
            continue;
        }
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
pub(super) fn signing_key(network: NetworkType, origin: &KeyOrigin) -> Option<PqKeyOrigin> {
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

    /// What [`plan_shielding`] returns for a software wallet: the value of each coin, the amount,
    /// the change and the fee. The payment that it makes of them has to agree. `None` shields the
    /// most.
    fn plan(
        coins: &[FundedCoin],
        amount: Option<u64>,
    ) -> Result<(Vec<u64>, u64, u64, u64), String> {
        let amount = amount.map_or(PaymentAmount::Max, |amount| {
            PaymentAmount::Exact(Zatoshis::const_from_u64(amount))
        });
        let plan = plan_shielding(NETWORK, coins, amount, CoinSigner::Software);
        let plan = plan.map_err(|e| format!("{e:?}"))?;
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
    fn a_keystone_signs_for_only_so_many_coins() {
        let legacy = (0..45).map(|extra| legacy_coin(1_000_000 + extra, false));
        let pq = (0..20).map(|index| pq_coin(index, 1_000_000));
        for (coins, most) in [(legacy.collect::<Vec<_>>(), 40), (pq.collect(), 7)] {
            let plan = |amount| plan_shielding(NETWORK, &coins, amount, CoinSigner::Keystone);
            let all = plan(PaymentAmount::Max).unwrap();
            assert_eq!(all.coins().len(), most);
            let more = (all.amount() + Zatoshis::const_from_u64(1)).unwrap();
            let more = plan(PaymentAmount::Exact(more)).map(|_| ());
            assert!(matches!(more, Err(PaymentError::TooLarge)));
        }
    }

    /// Several transactions don't help if no coins cover the fee of one.
    #[test]
    fn coins_that_shield_nothing_are_not_too_large() {
        let mut coins = vec![pq_coin(1, 2_000); 7];
        for (index, (coin, _)) in (0..).zip(&mut coins) {
            let SelectedCoin::PqTransparent { outpoint, .. } = coin else {
                panic!()
            };
            *outpoint = OutPoint::new([2; 32], index);
        }
        coins.push(legacy_coin(1_000, false));
        for amount in [None, Some(1), Some(13_000)] {
            let made = plan(&coins, amount);
            assert_eq!(made, Err("InsufficientFunds".into()), "{amount:?}");
        }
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
