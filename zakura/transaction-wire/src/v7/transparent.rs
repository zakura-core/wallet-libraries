//! Legacy and PQ transparent fields share a bundle and a lock time.
use super::{PqInput, PqOutput, V7Fields, amount, required, sighash};
use crate::{DecodeError, Reader, TransactionView, TransparentInput, TransparentOutput};
use zcash_protocol::consensus::BranchId;

// Common uses a 16-bit index for each input within its own bundle.
const MAX_V7_INPUT_COUNT: usize = 65_536;

/// The `TransparentSighashInfo` of a PQ input under individual authorization: one
/// variant byte (0) and no associated data.
const INDIVIDUAL: [u8; 1] = [0];
/// The `TransparentSighashInfo` of every PQ input under shared authorization: one
/// variant byte (provisionally 1, pending assignment) and no associated data.
const SHARED: [u8; 1] = [1];
/// Shared authorization covers 2 to 512 PQ inputs inclusive.
const SHARED_INPUTS: core::ops::RangeInclusive<usize> = 2..=512;

fn input_count(reader: &mut Reader<'_>, field: &'static str) -> Result<usize, DecodeError> {
    let count = reader.compact_size(field)?;
    if count > MAX_V7_INPUT_COUNT {
        return Err(DecodeError::InvalidV7("too many transparent inputs"));
    }
    reader.check_count(field, count, 40)?;
    Ok(count)
}

pub(super) fn read<'a>(
    view: &mut TransactionView<'a>,
    fields: &mut V7Fields<'a>,
    e: &mut Reader<'a>,
    auth: &mut Option<Reader<'a>>,
    branch: Option<BranchId>,
) -> Result<(), DecodeError> {
    let n = input_count(e, "legacy inputs")?;
    view.transparent_inputs = e.elements(n, |r| {
        let input = TransparentInput {
            prevout_txid: r.array("prevout txid")?,
            prevout_index: r.u32_le("prevout index")?,
            sequence: r.u32_le("sequence")?,
            script_sig: &[],
        };
        if input.prevout_txid == &[0; 32] && input.prevout_index == u32::MAX {
            return Err(DecodeError::InvalidV7("null legacy prevout"));
        }
        Ok(input)
    })?;
    let legacy_outputs = e.count("legacy outputs", 9)?;
    view.transparent_outputs = e.elements(legacy_outputs, |r| {
        Ok(TransparentOutput {
            value: amount(r)?,
            script_pubkey: r.var_bytes("scriptPubKey")?,
        })
    })?;
    let start = e.position();
    let pq_ins = input_count(e, "PQ inputs")?;
    fields.pq_inputs = e.elements(pq_ins, |r| {
        let input = PqInput {
            prevout_txid: r.array("PQ prevout txid")?,
            prevout_index: r.u32_le("PQ prevout index")?,
            sequence: r.u32_le("PQ sequence")?,
            script_sig: &[],
        };
        if input.prevout_txid == &[0; 32] && input.prevout_index == u32::MAX {
            return Err(DecodeError::InvalidV7("null PQ prevout"));
        }
        Ok(input)
    })?;
    let pq_outs = e.count("PQ outputs", 42)?;
    fields.pq_outputs.reserve(pq_outs);
    for offset in 0..pq_outs {
        let r = &mut *e;
        let value = amount(r)?;
        let format = r.u8("PQ format")?;
        let scheme = r.u8("PQ scheme")?;
        if (format, scheme) != (0, 1) {
            return Err(DecodeError::InvalidV7(
                "unassigned PQ output format or scheme",
            ));
        }
        // Two CompactSize counts sum to at most 2 * MAX_COMPACT_SIZE.
        let outpoint_index = (legacy_outputs + offset) as u32;
        fields.pq_outputs.push(PqOutput {
            outpoint_index,
            value,
            format,
            scheme,
            commitment: r.array("PQ commitment")?,
        });
    }
    fields.pq_effects = e.since(start);
    if n == 0 && pq_ins == 0 {
        if legacy_outputs == 0 && pq_outs == 0 {
            return Err(DecodeError::InvalidV7("empty transparent bundle"));
        }
        if auth.is_some() {
            return Err(DecodeError::InvalidV7(
                "transparent authorization without inputs",
            ));
        }
    } else {
        view.lock_time = e.u32_le("lock time")?;
        let a = required(auth)?;
        // Legacy inputs only ever use individual authorization.
        for input in &mut view.transparent_inputs {
            sighash(a)?;
            input.script_sig = a.var_bytes("input script")?;
        }
        let mut shared = None;
        for input in &mut fields.pq_inputs {
            let this = match a.var_bytes("sighash info")? {
                info if info == INDIVIDUAL => false,
                info if info == SHARED => true,
                _ => {
                    return Err(DecodeError::InvalidV7(
                        "expected PQ sighash variant zero or one with no arguments",
                    ));
                }
            };
            if shared.is_some_and(|previous| previous != this) {
                return Err(DecodeError::InvalidV7("PQ inputs mix sighash variants"));
            }
            shared = Some(this);
            input.script_sig = a.var_bytes("input script")?;
        }
        if shared == Some(true) {
            check_shared(view.transparent_inputs.len(), &fields.pq_inputs, branch)?;
            fields.shared_pq_authorization = true;
        }
    }
    Ok(())
}

/// The encoding rules of shared authorization that the transaction alone determines.
/// Whether every spent coin has the same commitment, and whether the first script
/// satisfies it, need the spent coins and are left to full validators.
fn check_shared(
    legacy_inputs: usize,
    inputs: &[PqInput<'_>],
    branch: Option<BranchId>,
) -> Result<(), DecodeError> {
    // A v7 transaction is otherwise valid only under NU8 or a later, possibly unknown,
    // branch, and NU8 rejects shared authorization in every block.
    if branch == Some(BranchId::Nu8) {
        return Err(DecodeError::InvalidV7(
            "shared PQ authorization is not valid under the NU8 branch",
        ));
    }
    if legacy_inputs != 0 {
        return Err(DecodeError::InvalidV7(
            "shared PQ authorization with legacy transparent inputs",
        ));
    }
    if !SHARED_INPUTS.contains(&inputs.len()) {
        return Err(DecodeError::InvalidV7(
            "shared PQ authorization needs 2 to 512 PQ inputs",
        ));
    }
    let (first, later) = inputs.split_first().expect("at least two inputs");
    if later.iter().any(|input| input.sequence != first.sequence) {
        return Err(DecodeError::InvalidV7(
            "shared PQ inputs have different sequence numbers",
        ));
    }
    if first.script_sig.is_empty() {
        return Err(DecodeError::InvalidV7(
            "first shared PQ input has an empty script",
        ));
    }
    if later.iter().any(|input| !input.script_sig.is_empty()) {
        return Err(DecodeError::InvalidV7(
            "later shared PQ input has a nonempty script",
        ));
    }
    Ok(())
}

#[test]
fn input_counts_match_common_at_the_index_limit() {
    for count in [65_536u32, 65_537] {
        let mut bytes = alloc::vec![0xfe];
        bytes.extend(count.to_le_bytes());
        if count == 65_536 {
            bytes.resize(bytes.len() + 40 * count as usize, 0);
        }
        let result = input_count(&mut Reader::new(&bytes), "inputs");
        if count == 65_536 {
            assert_eq!(result, Ok(65_536));
        } else {
            assert_eq!(
                result,
                Err(DecodeError::InvalidV7("too many transparent inputs"))
            );
        }
    }
}
