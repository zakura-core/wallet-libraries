//! ZIP 248 transactions. First delimit the three maps, then read each pair of
//! effecting and authorizing payloads into the same views used by older formats.
use crate::{ActionPool, DecodeError, Reader, TransactionView, read_balance};
use alloc::vec::Vec;
use zcash_protocol::{
    consensus::BranchId,
    value::{ZatBalance, Zatoshis},
};

mod shielded;
mod transparent;

// Keep the normal dependency compatible with protocol releases predating these constants.
pub(super) const VERSION: u32 = 7;
pub(super) const GROUP_ID: u32 = 0x8787_a320;

/// A PQ transparent input. Legacy and PQ coins share the same outpoint index space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqInput<'a> {
    /// Previous transaction ID, in protocol byte order.
    pub prevout_txid: &'a [u8; 32],
    /// Index in the previous transaction, counting legacy outputs first.
    pub prevout_index: u32,
    /// Sequence number.
    pub sequence: u32,
    /// Borrowed authorization script.
    pub script_sig: &'a [u8],
}
/// A PQ transparent output. Its commitment is separate from legacy locking scripts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqOutput<'a> {
    /// Outpoint index, counting the legacy outputs before this PQ output.
    pub outpoint_index: u32,
    /// Amount received.
    pub value: Zatoshis,
    /// Output format byte.
    pub format: u8,
    /// Signature scheme byte.
    pub scheme: u8,
    /// Commitment to the spending condition.
    pub commitment: &'a [u8; 32],
}

/// Additional transaction data carried by the NU8 v7 format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V7Fields<'a> {
    pub(super) deltas_raw: &'a [u8],
    pub(super) pq_effects: &'a [u8],
    pub(super) effects: [Option<&'a [u8]>; 5],
    deltas: [ZatBalance; 7],
    coinbase_height: Option<u32>,
    pq_inputs: Vec<PqInput<'a>>,
    pq_outputs: Vec<PqOutput<'a>>,
}
impl<'a> V7Fields<'a> {
    /// PQ inputs, in wire order, independent of legacy input indices.
    pub fn pq_inputs(&self) -> &[PqInput<'a>] {
        &self.pq_inputs
    }
    /// PQ outputs, in wire order, with their indices in the shared outpoint space.
    pub fn pq_outputs(&self) -> &[PqOutput<'a>] {
        &self.pq_outputs
    }
    /// The signed value pool delta for a registered bundle type, zero when omitted.
    pub fn value_pool_delta(&self, bundle_type: u8) -> Option<ZatBalance> {
        self.deltas.get(usize::from(bundle_type)).copied()
    }
    /// Height supplied by the miner in the v7 coinbase bundle.
    pub fn coinbase_height(&self) -> Option<u32> {
        self.coinbase_height
    }
    /// Signed fee delta. It is nonpositive for ordinary transactions and nonnegative
    /// for coinbases, which collect block fees. A missing entry is zero.
    pub fn fee_delta(&self) -> ZatBalance {
        self.deltas[5]
    }
    /// Signed ZIP 233 monetary removal, separate from the fee. A missing entry is zero.
    pub fn monetary_removal_delta(&self) -> ZatBalance {
        self.deltas[6]
    }

    /// Canonical bytes of the coinbase payload, if present.
    pub fn coinbase_payload(&self) -> Option<&'a [u8]> {
        self.effects[1]
    }
}

/// The Ironwood bundle type, whose variant 2 adds per-action delivery data.
const IRONWOOD: usize = 4;
/// The prototype variant number of the Ironwood delivery bundle `(4, 2)`.
pub(super) const DELIVERY_VARIANT: usize = 2;

/// Reads a bundle identifier, returning its type and variant. Every registered type
/// is supported at variant 0, and Ironwood also at the delivery variant.
fn id(r: &mut Reader<'_>, previous: &mut Option<usize>) -> Result<(usize, usize), DecodeError> {
    let ty = r.compact_size("bundle type")?;
    let variant = r.compact_size("bundle variant")?;
    if previous.is_some_and(|p| ty <= p) {
        return Err(DecodeError::InvalidV7("map keys must increase"));
    }
    *previous = Some(ty);
    let supported = variant == 0 || (ty == IRONWOOD && variant == DELIVERY_VARIANT);
    if ty > 6 || !supported {
        return Err(DecodeError::UnsupportedBundle {
            bundle_type: ty,
            variant,
        });
    }
    Ok((ty, variant))
}

/// The payloads of one map by bundle type, with the variant each was keyed by.
struct Payloads<'a> {
    payloads: [Option<&'a [u8]>; 5],
    variants: [usize; 5],
}

fn payloads<'a>(r: &mut Reader<'a>) -> Result<Payloads<'a>, DecodeError> {
    let mut result = Payloads {
        payloads: [None; 5],
        variants: [0; 5],
    };
    let mut previous = None;
    let count = r.count("bundle payloads", 3)?;
    for _ in 0..count {
        let (ty, variant) = id(r, &mut previous)?;
        let slot = result
            .payloads
            .get_mut(ty)
            .ok_or(DecodeError::InvalidV7("delta-only bundle has a payload"))?;
        *slot = Some(r.var_bytes("bundle payload")?);
        result.variants[ty] = variant;
    }
    Ok(result)
}

/// Rejects a bundle type that two maps key by different variants.
fn same_variant(bundle_type: usize, first: usize, second: usize) -> Result<(), DecodeError> {
    if first != second {
        return Err(DecodeError::MismatchedBundleVariant {
            bundle_type,
            first,
            second,
        });
    }
    Ok(())
}
pub(super) fn read<'a>(
    view: &mut TransactionView<'a>,
    r: &mut Reader<'a>,
) -> Result<(), DecodeError> {
    let branch = view.read_branch_id(r)?;
    view.expiry_height = Some(r.u32_le("expiry height")?);
    let mut deltas = [ZatBalance::zero(); 7];
    let mut delta_variants = [0; 7];
    let mut previous = None;
    let count = r.count("value pool deltas", 10)?;
    let start = r.position();
    for _ in 0..count {
        let (ty, variant) = id(r, &mut previous)?;
        let balance = read_balance(r, "v7 value pool delta")?;
        if balance == ZatBalance::zero() {
            return Err(DecodeError::InvalidV7("zero delta must be omitted"));
        }
        deltas[ty] = balance;
        delta_variants[ty] = variant;
    }
    let deltas_raw = r.since(start);
    let Payloads {
        payloads: effects,
        variants: effect_variants,
    } = payloads(r)?;
    let Payloads {
        payloads: auths,
        variants: auth_variants,
    } = payloads(r)?;
    let mut fields = V7Fields {
        deltas_raw,
        coinbase_height: None,
        pq_effects: &[],
        effects,
        deltas,
        pq_inputs: Vec::new(),
        pq_outputs: Vec::new(),
    };
    for (ty, (effect, auth)) in effects.into_iter().zip(auths).enumerate() {
        let Some(payload) = effect else {
            if auth.is_some() || deltas[ty] != ZatBalance::zero() {
                return Err(DecodeError::InvalidV7("missing effecting bundle"));
            }
            continue;
        };
        // Only Ironwood has a second variant; a delta or authorization must name the
        // same variant as the effecting payload it belongs to.
        let variant = effect_variants[ty];
        if deltas[ty] != ZatBalance::zero() {
            same_variant(ty, delta_variants[ty], variant)?;
        }
        if auth.is_some() {
            same_variant(ty, variant, auth_variants[ty])?;
        }
        let mut e = Reader::new(payload);
        let mut a = auth.map(Reader::new);
        match ty {
            0 => transparent::read(view, &mut fields, &mut e, &mut a)?,
            1 => {
                if a.is_some() {
                    return Err(DecodeError::InvalidV7("coinbase has authorizing data"));
                }
                fields.coinbase_height = Some(coinbase(&mut e)?);
            }
            2 => view.sapling = Some(shielded::sapling(&mut e, required(&mut a)?, deltas[ty])?),
            3 | 4 => {
                let pool = if ty == 3 {
                    ActionPool::Orchard
                } else {
                    ActionPool::Ironwood
                };
                let delivery = variant == DELIVERY_VARIANT;
                if delivery && let Some(branch) = branch.filter(|b| !delivery_active(*b)) {
                    return Err(DecodeError::DeliveryNotActiveInBranch {
                        branch_id: u32::from(branch),
                    });
                }
                let bundle =
                    shielded::actions(&mut e, required(&mut a)?, deltas[ty], pool, delivery)?;
                match pool {
                    ActionPool::Orchard => view.orchard = Some(bundle),
                    ActionPool::Ironwood => view.ironwood = Some(bundle),
                }
            }
            _ => unreachable!("payload map has five registered slots"),
        }
        if e.remaining() != 0 || a.is_some_and(|a| a.remaining() != 0) {
            return Err(DecodeError::InvalidV7("trailing bytes in bundle"));
        }
    }
    // The coinbase payload sorts before the Ironwood one, so both are known by now.
    if fields.coinbase_height.is_some() && view.ironwood.as_ref().is_some_and(|b| b.has_delivery())
    {
        return Err(DecodeError::DeliveryInCoinbase);
    }
    if fields.coinbase_height.is_none() && view.expiry_height.is_some_and(|h| h >= 500_000_000) {
        return Err(DecodeError::InvalidV7(
            "non-coinbase expiry height is out of range",
        ));
    }
    view.v7 = Some(fields);
    Ok(())
}
/// Whether a known consensus branch activates the Ironwood delivery variant, as
/// Common's bundle registry decides it. Unknown branch IDs are accepted as future
/// upgrades, as for transaction versions; a caller that needs activation checked
/// against the block height must check the branch ID itself.
fn delivery_active(branch: BranchId) -> bool {
    use BranchId::*;
    !matches!(
        branch,
        Sprout
            | Overwinter
            | Sapling
            | Blossom
            | Heartwood
            | Canopy
            | Nu5
            | Nu6
            | Nu6_1
            | Nu6_2
            | Nu6_3
            | Nu7
            | Nu8
    )
}
fn required<'r, 'a>(a: &'r mut Option<Reader<'a>>) -> Result<&'r mut Reader<'a>, DecodeError> {
    a.as_mut()
        .ok_or(DecodeError::InvalidV7("missing authorizing bundle"))
}
fn sighash(r: &mut Reader<'_>) -> Result<(), DecodeError> {
    if r.var_bytes("sighash info")? != [0] {
        return Err(DecodeError::InvalidV7(
            "expected sighash variant zero with no arguments",
        ));
    }
    Ok(())
}
fn coinbase(r: &mut Reader<'_>) -> Result<u32, DecodeError> {
    let height = r.u32_le("block height")?;
    if height == 0 {
        return Err(DecodeError::InvalidV7("zero coinbase height"));
    }
    amount(r)?;
    let deposits = r.count("lockbox deposits", 9)?;
    let mut previous = None;
    for _ in 0..deposits {
        let id = r.compact_size("lockbox ID")?;
        if previous.is_some_and(|p| id <= p) {
            return Err(DecodeError::InvalidV7("lockbox IDs must increase"));
        }
        previous = Some(id);
        if amount(r)?.is_zero() {
            return Err(DecodeError::InvalidV7("zero lockbox deposit"));
        }
    }
    if r.var_bytes("miner data")?.len() > 94 {
        return Err(DecodeError::InvalidV7("miner data exceeds 94 bytes"));
    }
    let signals = r.count("miner signals", 2)?;
    let encoded = r.take(2 * signals, "miner signals")?;
    if !encoded
        .as_chunks::<2>()
        .0
        .iter()
        .is_sorted_by(|a, b| a[0] < b[0])
    {
        return Err(DecodeError::InvalidV7("miner signal codes must increase"));
    }
    if signals > 0 {
        r.take(16, "poll digest")?;
    }
    Ok(height)
}
fn amount(r: &mut Reader<'_>) -> Result<Zatoshis, DecodeError> {
    Zatoshis::from_nonnegative_i64_le_bytes(r.le_bytes8("amount")?)
        .map_err(|_| DecodeError::ValueOutOfRange { field: "v7 amount" })
}
