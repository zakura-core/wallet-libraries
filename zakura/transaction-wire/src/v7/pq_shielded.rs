//! Borrow the effects and authorizations separately. Each proof belongs to one record.
use super::{DecodeError, Reader, V7Fields, amount, read_balance};
use alloc::{collections::BTreeSet, vec::Vec};
use zcash_protocol::value::{ZatBalance, Zatoshis};

/// Withdrawal to the sole PQ transparent output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaplingWithdrawal<'a> {
    /// Frozen Sapling root.
    pub root: &'a [u8; 32],
    /// Both nullifiers, including any padding.
    pub nullifiers: [&'a [u8; 32]; 2],
    /// Unverified proof.
    pub proof: &'a [u8],
}

/// Additional Orchard spends authorized by an Ironwood key switch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrchardKeySwitch<'a> {
    /// Frozen Orchard root.
    pub anchor: &'a [u8; 32],
    /// Spends in transaction order.
    pub spends: Vec<OrchardSpend<'a>>,
    pub(crate) records: &'a [u8],
}

/// A single Orchard proof and its public inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrchardSpend<'a> {
    /// All ten nullifiers, including padding.
    pub nullifiers: &'a [[u8; 32]; 10],
    /// Value entering the key switch.
    pub value: Zatoshis,
    /// Unverified proof.
    pub proof: &'a [u8],
}

/// NU9 payment or key switch. A key switch can spend Ironwood alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IronwoodJoinSplitBundle<'a> {
    /// Ironwood recovery tree root.
    pub anchor: &'a [u8; 32],
    /// Each record has its own input and output counts.
    pub joinsplits: Vec<IronwoodJoinSplit<'a>>,
    /// Key commitment and shared authorization proof, only for a switch.
    pub key_switch: Option<(&'a [u8; 64], &'a [u8])>,
}

/// One payment or key switch record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IronwoodJoinSplit<'a> {
    /// All inputs, including padding.
    pub nullifiers: &'a [[u8; 32]],
    /// Net value leaving Ironwood.
    pub value_balance: ZatBalance,
    /// Outputs in commitment tree order.
    pub outputs: Vec<IronwoodOutput<'a>>,
    /// Unverified proof of this record.
    pub proof: &'a [u8],
}

/// An encrypted output and its corresponding trailing payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IronwoodOutput<'a> {
    /// Extracted commitment.
    pub cmx: &'a [u8; 32],
    /// Ephemeral public key.
    pub ephemeral_key: &'a [u8; 32],
    /// Encrypted note.
    pub enc_ciphertext: &'a [u8; 580],
    /// Outgoing ciphertext.
    pub out_ciphertext: &'a [u8; 80],
    /// Fixed opaque payload.
    pub payload: &'a [u8; crate::OPAQUE_PAYLOAD_LEN],
}

fn proof<'a>(a: &mut Reader<'a>) -> Result<&'a [u8], DecodeError> {
    let bytes = a.var_bytes("proof")?;
    if bytes.is_empty() {
        return Err(DecodeError::InvalidV7("empty proof"));
    }
    Ok(bytes)
}

pub(super) fn sapling<'a>(
    e: &mut Reader<'a>,
    a: &mut Reader<'a>,
) -> Result<SaplingWithdrawal<'a>, DecodeError> {
    let root = e.array("frozen root")?;
    let nullifiers = [e.array("nullifier")?, e.array("nullifier")?];
    if nullifiers[0] == nullifiers[1] || a.remaining() == 0 {
        return Err(DecodeError::InvalidV7("invalid Sapling withdrawal"));
    }
    Ok(SaplingWithdrawal {
        root,
        nullifiers,
        proof: a.take(a.remaining(), "Sapling proof")?,
    })
}

pub(super) fn orchard<'a>(
    e: &mut Reader<'a>,
    a: &mut Reader<'a>,
    delta: ZatBalance,
) -> Result<OrchardKeySwitch<'a>, DecodeError> {
    let count = e.count("Orchard spends", 10 * 32 + 8)?;
    let start = e.position();
    let anchor = a.array("Orchard anchor")?;
    let mut seen = BTreeSet::new();
    let mut total = 0i128;
    let spends = e.elements(count, |r| {
        let nullifiers = r.take(320, "Orchard nullifiers")?.as_chunks::<32>().0;
        if nullifiers.iter().any(|nf| !seen.insert(nf)) {
            return Err(DecodeError::InvalidV7("duplicate Orchard nullifier"));
        }
        let value = amount(r)?;
        total += i128::from(u64::from(value));
        Ok(OrchardSpend {
            nullifiers: nullifiers.try_into().expect("ten nullifiers"),
            value,
            proof: proof(a)?,
        })
    })?;
    if spends.is_empty() || total != i128::from(i64::from(delta)) {
        return Err(DecodeError::InvalidV7("invalid Orchard spend total"));
    }
    Ok(OrchardKeySwitch {
        anchor,
        spends,
        records: e.since(start),
    })
}

pub(super) fn ironwood<'a>(
    e: &mut Reader<'a>,
    a: &mut Reader<'a>,
    delta: ZatBalance,
) -> Result<IronwoodJoinSplitBundle<'a>, DecodeError> {
    const RECORD: usize = 64 + 580 + 80;
    let count = e.count(
        "JoinSplits",
        2 + 64 + 8 + 2 * (RECORD + crate::OPAQUE_PAYLOAD_LEN),
    )?;
    let anchor = a.array("Ironwood anchor")?;
    let mut seen = BTreeSet::new();
    let mut total = 0i128;
    // Payloads follow the tag. Hold each bounded output slice until we reach them.
    let records = e.elements(count, |r| {
        let n = r.compact_size("inputs")?;
        let m = r.compact_size("outputs")?;
        if !matches!((n, m), (2, 2) | (5, 5) | (10, 2)) {
            return Err(DecodeError::InvalidV7("invalid JoinSplit dimensions"));
        }
        let nullifiers = r.take(n * 32, "nullifiers")?.as_chunks::<32>().0;
        if nullifiers.iter().any(|nf| !seen.insert(nf)) {
            return Err(DecodeError::InvalidV7("duplicate Ironwood nullifier"));
        }
        let balance = read_balance(r, "JoinSplit balance")?;
        total += i128::from(i64::from(balance));
        Ok((nullifiers, balance, m, r.take(m * RECORD, "outputs")?))
    })?;
    if count == 0 || total != i128::from(i64::from(delta)) {
        return Err(DecodeError::InvalidV7("invalid JoinSplit total"));
    }
    let commitment = match e.u8("JoinSplit tag")? {
        1 => None,
        3 => Some(e.array("key commitment")?),
        _ => return Err(DecodeError::InvalidV7("unknown JoinSplit tag")),
    };
    let mut joinsplits = Vec::with_capacity(count);
    for (nullifiers, value_balance, m, data) in records {
        if (nullifiers.len() == 10) != commitment.is_some() {
            return Err(DecodeError::InvalidV7("JoinSplit does not match its tag"));
        }
        let outputs = Reader::new(data).elements(m, |r| {
            Ok(IronwoodOutput {
                cmx: r.array("cmx")?,
                ephemeral_key: r.array("ephemeral key")?,
                enc_ciphertext: r.array("note ciphertext")?,
                out_ciphertext: r.array("outgoing ciphertext")?,
                payload: e.array("opaque payload")?,
            })
        })?;
        joinsplits.push(IronwoodJoinSplit {
            nullifiers,
            value_balance,
            outputs,
            proof: proof(a)?,
        });
    }
    let key_switch = match commitment {
        Some(key) => Some((key, proof(a)?)),
        None => None,
    };
    Ok(IronwoodJoinSplitBundle {
        anchor,
        joinsplits,
        key_switch,
    })
}

pub(super) fn check(fields: &V7Fields<'_>) -> Result<(), DecodeError> {
    let d = fields.deltas;
    let zero = ZatBalance::zero();
    let valid = if fields.sapling_withdrawal.is_some() {
        matches!(
            fields.effects,
            [Some([0, 0, 0, 1, ..]), None, Some(_), None, None]
        ) && matches!(fields.pq_outputs.as_slice(), [out] if out.value > Zatoshis::ZERO && d[0] == -ZatBalance::from(out.value))
            && d[5] < zero
            && d[2] + d[5] == Some(-d[0])
    } else if let Some(bundle) = &fields.ironwood_joinsplit {
        // Only Ironwood payments may carry transparent coins. A key switch
        // cannot include even a transparent bundle with zero net value.
        fields.effects[1..3].iter().all(Option::is_none)
            && (fields.effects[0].is_none() || bundle.key_switch.is_none())
            && fields.effects[3].is_some() == fields.orchard_key_switch.is_some()
            && (fields.orchard_key_switch.is_none() || bundle.key_switch.is_some())
            && d[5] <= zero
            && d[0] + d[4] + d[3] == Some(-d[5])
    } else {
        false
    };
    if valid && d[6] == zero {
        Ok(())
    } else {
        Err(DecodeError::InvalidV7(
            "invalid PQ shielded bundle combination or fee",
        ))
    }
}
