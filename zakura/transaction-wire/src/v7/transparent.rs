//! Legacy and PQ transparent fields share a bundle and a lock time.
use super::{PqInput, PqOutput, V7Fields, amount, required, sighash};
use crate::{DecodeError, Reader, TransactionView, TransparentInput, TransparentOutput};

pub(super) fn read<'a>(
    view: &mut TransactionView<'a>,
    fields: &mut V7Fields<'a>,
    e: &mut Reader<'a>,
    auth: &mut Option<Reader<'a>>,
) -> Result<(), DecodeError> {
    let n = e.count("legacy inputs", 40)?;
    view.transparent_inputs = e.elements(n, |r| {
        Ok(TransparentInput {
            prevout_txid: r.array("prevout txid")?,
            prevout_index: r.u32_le("prevout index")?,
            sequence: r.u32_le("sequence")?,
            script_sig: &[],
        })
    })?;
    let legacy_outputs = e.count("legacy outputs", 9)?;
    view.transparent_outputs = e.elements(legacy_outputs, |r| {
        Ok(TransparentOutput {
            value: amount(r)?,
            script_pubkey: r.var_bytes("scriptPubKey")?,
        })
    })?;
    let start = e.position();
    let pq_ins = e.count("PQ inputs", 40)?;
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
        for script in view
            .transparent_inputs
            .iter_mut()
            .map(|i| &mut i.script_sig)
            .chain(fields.pq_inputs.iter_mut().map(|i| &mut i.script_sig))
        {
            sighash(a)?;
            *script = a.var_bytes("input script")?;
        }
    }
    Ok(())
}
