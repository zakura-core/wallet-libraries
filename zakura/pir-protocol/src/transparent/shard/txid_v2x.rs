//! The display source record: the v1 record body (whole-transaction
//! metadata and every output) plus every transparent input with the value and
//! locking script of the output it spends. Display journals keep it, and
//! published v2 entries ([`crate::transparent::shard::txid::DisplayEntry`]) are derived from it, so
//! a change to what an entry holds is a republish rather than a new ingest.
//!
//! Encoding: one version byte [`VERSION`], then the v1 record body unchanged
//! (flags, metadata, LEB128 output count, outputs), then the NSM burn and PQ output count
//! as LEB128 values, one format byte per trailing PQ output, and exactly
//! `metadata.transparent_input_count` inputs in transaction order, each
//! `prevout txid (32 B) || LEB128 index || LEB128 value || LEB128 script
//! length || script`. The input count is not repeated: the metadata already
//! carries it, and one count leaves no room for disagreement. Replacing the
//! version byte with 1 and dropping the extension yields the v1 encoding of
//! [`TransparentDisplayRecordV2x::v1`], byte for byte.
use crate::transparent::events::{
    FeeState, MAX_MONEY, Txid, decode_varint, encode_varint, varint_len,
};
use crate::transparent::filter::LookupKey;
use crate::transparent::shard::txid::{DisplayFacts, DisplayOutput, DisplayRecord, Error};
use crate::transparent::shard::txid_v1::TransparentDisplayRecord;

pub const CODEC: &str = "transparent-txid-display-v2x";
/// Never 1, so neither codec decodes the other's bytes.
pub const VERSION: u8 = 0xf3;
/// Same structural bound as a v1 output script. Consensus refuses to execute
/// locking scripts over 10,000 bytes, but the codec does not rely on that.
pub const MAX_INPUT_SCRIPT_BYTES: usize = 2_000_000;
/// The v1 encoder already bounds 41 bytes per input inside a 2 MB transaction.
pub const MAX_INPUTS: usize = 2_000_000 / 41;
/// Prevout scripts are not bounded by the spending transaction's size, so this
/// is a measurement ceiling rather than a consensus bound. A record above it
/// stops the ingest loudly instead of being truncated.
pub const MAX_RECORD_BYTES: usize = 64 << 20;

fn bad(s: &str) -> Error {
    Error(s.into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayInput {
    pub prevout_txid: Txid,
    pub prevout_index: u32,
    /// The resolved value of the output this input spends.
    pub value: u64,
    /// The spent output's legacy locking script or canonical PQ table key.
    pub script: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransparentDisplayRecordV2x {
    pub record: TransparentDisplayRecord,
    pub inputs: Vec<DisplayInput>,
    /// ZIP 233 removal in zatoshis.
    pub nsm_burn: u64,
    /// ZIP 248 places PQ outputs last. Each format byte identifies one trailing
    /// output whose payload holds the scheme byte and 32-byte commitment.
    pub pq_output_formats: Vec<u8>,
}

impl DisplayInput {
    /// Encoded bytes this input adds to the record.
    pub fn encoded_len(&self) -> usize {
        32 + varint_len(u64::from(self.prevout_index))
            + varint_len(self.value)
            + varint_len(self.script.len() as u64)
            + self.script.len()
    }
}

fn read_var(bytes: &[u8], at: &mut usize, max: u64) -> Result<u64, Error> {
    let (v, n) = decode_varint(bytes.get(*at..).ok_or_else(|| bad("truncated"))?, max)
        .map_err(|e| Error(e.to_string()))?;
    *at += n;
    Ok(v)
}

impl TransparentDisplayRecordV2x {
    /// The record with its inputs stripped: exactly what v1 published.
    pub fn v1(&self) -> &TransparentDisplayRecord {
        &self.record
    }

    /// The facts a published entry is derived from: the body's metadata and
    /// outputs, and each input's spent output in input order. A published
    /// entry needs the exact fee, which every ingest resolves.
    pub fn facts(&self) -> Result<DisplayFacts, Error> {
        let fee = match self.record.metadata.fee {
            FeeState::Exact(fee) => fee,
            FeeState::NotApplicable => 0,
            FeeState::Unknown => return Err(bad("a display entry needs the exact fee")),
        };
        self.validate()?;
        Ok(DisplayFacts {
            nsm_burn: self.nsm_burn,
            txid: self.record.txid,
            coinbase: self.record.coinbase,
            fee,
            has_shielded_components: self.record.metadata.has_shielded_components,
            spent: self
                .inputs
                .iter()
                .map(|input| DisplayOutput {
                    value: input.value,
                    script: input.script.clone(),
                })
                .collect(),
            outputs: self.record.outputs.clone(),
        })
    }

    /// The published entry of this transaction, with its txid.
    pub fn display_record(&self) -> Result<DisplayRecord, Error> {
        self.validate()?;
        let fee = match self.record.metadata.fee {
            FeeState::Exact(fee) => fee,
            FeeState::NotApplicable => 0,
            FeeState::Unknown => return Err(bad("a display entry needs the exact fee")),
        };
        Ok(DisplayRecord {
            txid: self.record.txid,
            entry: super::txid::display_entry(
                &self.record.txid,
                self.record.coinbase,
                fee,
                self.nsm_burn,
                self.record.metadata.has_shielded_components,
                self.inputs.iter().map(|i| (i.value, i.script.as_slice())),
                &self.record.outputs,
            )?,
        })
    }

    pub fn legacy_count(&self) -> Result<usize, Error> {
        self.record
            .outputs
            .len()
            .checked_sub(self.pq_output_formats.len())
            .ok_or_else(|| bad("PQ output count"))
    }

    /// Decode a spent key. Empty legacy scripts have no lookup key.
    pub fn input_key(&self, index: usize) -> Result<Option<LookupKey>, Error> {
        let input = self.inputs.get(index).ok_or_else(|| bad("input index"))?;
        if input.script.is_empty() {
            return Ok(None);
        }
        LookupKey::from_table_key(&input.script)
            .map(Some)
            .ok_or_else(|| bad("invalid input key"))
    }

    /// Reconstruct the typed output without inferring its kind from its bytes.
    pub fn output_key(&self, index: usize) -> Result<LookupKey, Error> {
        let output = self
            .record
            .outputs
            .get(index)
            .ok_or_else(|| bad("output index"))?;
        let Some(offset) = index.checked_sub(self.legacy_count()?) else {
            return Ok(LookupKey::legacy(output.script.clone()));
        };
        let (&scheme, commitment) = output
            .script
            .split_first()
            .ok_or_else(|| bad("PQ scheme"))?;
        Ok(LookupKey::pq(
            self.pq_output_formats[offset],
            scheme,
            commitment.try_into().map_err(|_| bad("PQ commitment"))?,
        ))
    }

    /// Check journal and transaction bounds without serializing the inputs.
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_extension(self.record.validated_len()?)
    }

    fn validate_extension(&self, prefix: usize) -> Result<(), Error> {
        if self.nsm_burn > MAX_MONEY
            || self.record.outputs[self.legacy_count()?..]
                .iter()
                .any(|o| o.script.len() != 33)
        {
            return Err(bad("NSM burn or PQ output payload"));
        }
        let expected = if self.record.coinbase {
            0
        } else {
            self.record.metadata.transparent_input_count as usize
        };
        if self.inputs.len() != expected || self.inputs.len() > MAX_INPUTS {
            return Err(bad("input list does not match the input count"));
        }
        let mut length = prefix
            + varint_len(self.nsm_burn)
            + varint_len(self.pq_output_formats.len() as u64)
            + self.pq_output_formats.len();
        let mut seen = std::collections::BTreeSet::new();
        let mut total = 0u64;
        for input in &self.inputs {
            total = total
                .checked_add(input.value)
                .filter(|v| *v <= MAX_MONEY)
                .ok_or_else(|| bad("input value total"))?;
            if input.script.first() == Some(&0x6a)
                && LookupKey::from_table_key(&input.script).is_none()
            {
                return Err(bad("invalid PQ input key"));
            }
            if input.script.len() > MAX_INPUT_SCRIPT_BYTES {
                return Err(bad("input script length"));
            }
            length += input.encoded_len();
            if length > MAX_RECORD_BYTES {
                return Err(bad("record length"));
            }
            if !seen.insert((input.prevout_txid.0, input.prevout_index)) {
                return Err(bad("duplicate input outpoint"));
            }
        }
        let outputs: u64 = self.record.outputs.iter().map(|o| o.value).sum();
        let fee = match self.record.metadata.fee {
            FeeState::Exact(fee) => fee,
            FeeState::Unknown | FeeState::NotApplicable => 0,
        };
        let required = outputs + fee + self.nsm_burn;
        if required > MAX_MONEY {
            return Err(bad("outputs, fee and NSM burn exceed MAX_MONEY"));
        }
        if matches!(self.record.metadata.fee, FeeState::Exact(_))
            && !self.record.metadata.has_shielded_components
            && required != total
        {
            return Err(bad(
                "input values contradict the transparent fee and NSM burn",
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.record.encode_prefix(VERSION)?;
        self.validate_extension(out.len())?;
        encode_varint(self.nsm_burn, &mut out);
        encode_varint(self.pq_output_formats.len() as u64, &mut out);
        out.extend_from_slice(&self.pq_output_formats);
        for input in &self.inputs {
            out.extend_from_slice(&input.prevout_txid.0);
            encode_varint(u64::from(input.prevout_index), &mut out);
            encode_varint(input.value, &mut out);
            encode_varint(input.script.len() as u64, &mut out);
            out.extend_from_slice(&input.script);
        }
        Ok(out)
    }

    pub fn decode(txid: Txid, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_BYTES || bytes.first() != Some(&VERSION) {
            return Err(bad("version or size"));
        }
        let (record, mut at) = TransparentDisplayRecord::decode_prefix(txid, bytes)?;
        let prefix = at;
        let inputs = record.metadata.transparent_input_count as usize;
        let outputs = record.outputs.len();
        let nsm_burn = read_var(bytes, &mut at, MAX_MONEY)?;
        let count = read_var(bytes, &mut at, outputs as u64)? as usize;
        let pq_output_formats = bytes
            .get(at..at + count)
            .ok_or_else(|| bad("PQ formats"))?
            .to_vec();
        at += count;
        let inputs = if record.coinbase { 0 } else { inputs };
        if inputs > MAX_INPUTS || inputs > bytes.len().saturating_sub(at) / 35 {
            return Err(bad("truncated input list"));
        }
        let mut list = Vec::with_capacity(inputs);
        for _ in 0..inputs {
            let prevout_txid = Txid(
                bytes
                    .get(at..at + 32)
                    .ok_or_else(|| bad("truncated prevout"))?
                    .try_into()
                    .unwrap(),
            );
            at += 32;
            let prevout_index = read_var(bytes, &mut at, u64::from(u32::MAX))? as u32;
            let value = read_var(bytes, &mut at, MAX_MONEY)?;
            let len = read_var(bytes, &mut at, MAX_INPUT_SCRIPT_BYTES as u64)? as usize;
            let end = at.checked_add(len).ok_or_else(|| bad("script overflow"))?;
            let script = bytes
                .get(at..end)
                .ok_or_else(|| bad("truncated input script"))?
                .to_vec();
            at = end;
            list.push(DisplayInput {
                prevout_txid,
                prevout_index,
                value,
                script,
            });
        }
        if at != bytes.len() {
            return Err(bad("trailing data"));
        }
        let decoded = Self {
            record,
            inputs: list,
            nsm_burn,
            pq_output_formats,
        };
        decoded.validate_extension(prefix)?;
        Ok(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transparent::events::TransactionMetadata;

    fn input(tag: u8, value: u64, script: usize) -> DisplayInput {
        DisplayInput {
            prevout_txid: Txid([tag; 32]),
            prevout_index: u32::from(tag),
            value,
            script: vec![0x76; script],
        }
    }
    fn spend(
        inputs: Vec<DisplayInput>,
        outputs: Vec<DisplayOutput>,
    ) -> TransparentDisplayRecordV2x {
        let total: u64 = inputs.iter().map(|i| i.value).sum();
        let out: u64 = outputs.iter().map(|o| o.value).sum();
        TransparentDisplayRecordV2x {
            nsm_burn: 0,
            pq_output_formats: vec![],
            record: TransparentDisplayRecord {
                txid: Txid([7; 32]),
                coinbase: false,
                metadata: TransactionMetadata {
                    fee: FeeState::Exact(total - out),
                    transparent_input_count: inputs.len() as u32,
                    has_shielded_components: false,
                },
                outputs,
            },
            inputs,
        }
    }
    fn output(value: u64, script: usize) -> DisplayOutput {
        DisplayOutput {
            value,
            script: vec![0x51; script],
        }
    }
    fn round_trip(r: &TransparentDisplayRecordV2x) -> Vec<u8> {
        let b = r.encode().unwrap();
        assert_eq!(
            TransparentDisplayRecordV2x::decode(r.record.txid, &b).unwrap(),
            *r
        );
        // Stripping the inputs is exactly the published v1 encoding.
        let v1 = r.v1().encode().unwrap();
        assert_eq!(b[1..v1.len()], v1[1..]);
        assert_eq!(
            b.len()
                - v1.len()
                - varint_len(r.nsm_burn)
                - varint_len(r.pq_output_formats.len() as u64)
                - r.pq_output_formats.len(),
            r.inputs
                .iter()
                .map(DisplayInput::encoded_len)
                .sum::<usize>()
        );
        assert!(TransparentDisplayRecord::decode(r.record.txid, &b).is_err());
        assert!(TransparentDisplayRecordV2x::decode(r.record.txid, &v1).is_err());
        b
    }

    #[test]
    fn coinbase_lists_no_inputs() {
        let r = TransparentDisplayRecordV2x {
            nsm_burn: 0,
            pq_output_formats: vec![],
            record: TransparentDisplayRecord {
                txid: Txid([1; 32]),
                coinbase: true,
                metadata: TransactionMetadata {
                    fee: FeeState::NotApplicable,
                    transparent_input_count: 0,
                    has_shielded_components: false,
                },
                outputs: vec![output(625_000_000, 25)],
            },
            inputs: vec![],
        };
        assert_eq!(round_trip(&r).len(), r.v1().encode().unwrap().len() + 2);
        let mut limit = r.clone();
        limit.nsm_burn = MAX_MONEY - limit.record.outputs[0].value;
        round_trip(&limit);
        limit.nsm_burn += 1;
        assert!(limit.encode().is_err());
        let mut listed = r.clone();
        listed.inputs.push(input(1, 0, 0));
        assert!(listed.encode().is_err());
    }

    #[test]
    fn zip233_nsm_removal_allows_transparent_outputs_and_fee_below_inputs() {
        // A transparent-only v7 transaction removing 200 zatoshis to the ZIP 233 NSM
        // has inputs (1_000) == outputs (700) + fee (100) + nsm_burn (200).
        let mut r = spend(vec![input(1, 1_000, 25)], vec![output(700, 25)]);
        r.record.metadata.fee = FeeState::Exact(100);
        assert!(r.encode().is_err());
        r.nsm_burn = 200;
        round_trip(&r);
        let entry = r.display_record().unwrap().entry;
        assert_eq!(entry.fee, 100);
        // Outputs plus fee exceeding inputs without shielded components is still refused.
        r.record.metadata.fee = FeeState::Exact(301);
        assert!(r.encode().is_err());
    }

    #[test]
    fn spent_keys_use_the_canonical_input_encoding() {
        let mut record = spend(vec![input(1, 5, 33), input(2, 5, 0)], vec![]);
        assert_eq!(
            record.input_key(0).unwrap(),
            Some(LookupKey::legacy(vec![0x76; 33]))
        );
        assert_eq!(record.input_key(1).unwrap(), None);
        let pq = LookupKey::pq(0, 1, [7; 32]);
        record.inputs[1].script = pq.to_table_key().unwrap().into_owned();
        round_trip(&record);
        assert_eq!(record.input_key(1).unwrap(), Some(pq));
        record.inputs[1].script.pop();
        assert!(record.input_key(1).is_err());
        assert!(record.encode().is_err());
    }

    #[test]
    fn pq_output_kind_and_burn_survive_the_journal() {
        let mut r = spend(
            vec![input(1, 1000, 25)],
            vec![output(500, 33), output(400, 33)],
        );
        r.pq_output_formats = vec![7];
        r.record.metadata.has_shielded_components = true;
        r.nsm_burn = 50;
        round_trip(&r);
        assert_eq!(r.output_key(0).unwrap(), LookupKey::legacy(vec![0x51; 33]));
        assert_eq!(r.output_key(1).unwrap(), LookupKey::pq(7, 0x51, [0x51; 32]));
        let entry = r.display_record().unwrap().entry;
        assert!(entry.shielded_and_transparent_funding);
        assert_eq!(entry, r.facts().unwrap().entry().unwrap());
        r.record.outputs[1].script.pop();
        assert!(r.encode().is_err());
        r.pq_output_formats = vec![0; 3];
        assert!(r.validate().is_err());
    }

    #[test]
    fn mixed_shielded_need_not_balance_transparently() {
        // Shielded value can fund transparent outputs above the input total.
        let mut r = spend(vec![input(1, 1_000, 25)], vec![output(1_000, 25)]);
        r.record.outputs[0].value = 5_000;
        r.record.metadata.fee = FeeState::Exact(10_000);
        assert!(r.encode().is_err(), "transparent-only fee must balance");
        r.record.metadata.has_shielded_components = true;
        round_trip(&r);
        r.record.metadata.fee = FeeState::Unknown;
        round_trip(&r);
        r.nsm_burn = MAX_MONEY - r.record.outputs[0].value;
        round_trip(&r);
        r.nsm_burn += 1;
        assert!(r.encode().is_err());
    }

    #[test]
    fn same_block_prevout_and_order_are_preserved() {
        // The codec records the outpoint as given; an input spending an output
        // created earlier in the same block is an ordinary entry.
        let mut a = input(2, 300, 25);
        a.prevout_txid = Txid([9; 32]);
        a.prevout_index = 0;
        let b = input(1, 700, 23);
        let r = spend(vec![a.clone(), b.clone()], vec![output(900, 25)]);
        round_trip(&r);
        let swapped = spend(vec![b, a.clone()], vec![output(900, 25)]);
        assert_ne!(r.encode().unwrap(), swapped.encode().unwrap());
        let duplicate = spend(vec![a.clone(), a], vec![]);
        assert!(duplicate.encode().is_err());
    }

    #[test]
    fn scripts_beyond_the_journal_ceiling_and_bounds() {
        let r = spend(vec![input(1, 1_000, 65_536)], vec![output(1, 10_001)]);
        round_trip(&r);
        let r = spend(vec![input(1, 1_000, 0)], vec![]);
        round_trip(&r);
        let r = spend(vec![input(1, 1_000, MAX_INPUT_SCRIPT_BYTES + 1)], vec![]);
        assert!(r.encode().is_err());
        let mut r = spend(vec![input(1, MAX_MONEY, 1), input(2, 1, 1)], vec![]);
        r.record.metadata.has_shielded_components = true;
        r.record.metadata.fee = FeeState::Unknown;
        assert!(r.encode().is_err(), "input total above MAX_MONEY");
        let mut r = spend(vec![input(1, 1_000, 1)], vec![]);
        r.inputs.clear();
        assert!(r.encode().is_err(), "count must match metadata");
    }

    #[test]
    fn many_inputs() {
        let inputs: Vec<_> = (0..5_000u32)
            .map(|i| DisplayInput {
                prevout_txid: Txid([(i % 251) as u8; 32]),
                prevout_index: i,
                value: 10,
                script: vec![0xa9; 23 + (i % 3) as usize],
            })
            .collect();
        let r = spend(inputs, vec![output(10, 25)]);
        let b = round_trip(&r);
        assert!(b.len() > 5_000 * 32);
    }

    #[test]
    fn malformed_bytes_are_refused() {
        let r = spend(
            vec![input(1, 1_000, 25), input(2, 2_000, 3)],
            vec![output(2_500, 25)],
        );
        let b = r.encode().unwrap();
        for i in 0..b.len() {
            assert!(TransparentDisplayRecordV2x::decode(r.record.txid, &b[..i]).is_err());
        }
        let mut trailing = b.clone();
        trailing.push(0);
        assert!(TransparentDisplayRecordV2x::decode(r.record.txid, &trailing).is_err());
        // Overlong LEB128 for the first input's prevout index.
        let v1 = r.v1().encode().unwrap().len() + 2;
        let mut overlong = b.clone();
        overlong.splice(v1 + 32..v1 + 33, [0x81, 0]);
        assert!(TransparentDisplayRecordV2x::decode(r.record.txid, &overlong).is_err());
        // An input value reduced below outputs plus transparent fee is refused.
        let mut value = b.clone();
        value[v1 + 34] ^= 1;
        assert!(TransparentDisplayRecordV2x::decode(r.record.txid, &value).is_err());
        // A huge declared input count is refused before any allocation.
        let mut huge = b.clone();
        huge.splice(2..3, [0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert!(TransparentDisplayRecordV2x::decode(r.record.txid, &huge).is_err());
        let mut version = b;
        version[0] = 1;
        assert!(TransparentDisplayRecordV2x::decode(r.record.txid, &version).is_err());
    }

    #[test]
    fn the_published_entry_is_derived_from_the_source_record() {
        use crate::transparent::shard::txid::{Address, AddressKind};
        let p2pkh = |b: u8| [&[0x76, 0xa9, 0x14][..], &[b; 20], &[0x88, 0xac]].concat();
        let mut first = input(1, 600, 0);
        first.script = vec![0x51];
        let mut second = input(2, 400, 0);
        second.script = p2pkh(4);
        let mut r = spend(
            vec![first, second],
            vec![DisplayOutput {
                value: 900,
                script: p2pkh(5),
            }],
        );
        let entry = r.display_record().unwrap().entry;
        assert_eq!(entry.source, Address::from_script(&p2pkh(4)));
        assert_eq!(entry.source.kind, AddressKind::P2pkh);
        assert!(entry.multiple_source_scripts);
        assert_eq!(
            (entry.fee, entry.input_count, entry.output_count),
            (100, 2, 1)
        );
        assert_eq!(entry.outputs[0].unwrap().value, 900);
        r.record.metadata.fee = FeeState::Unknown;
        assert!(r.display_record().is_err());
    }
}
