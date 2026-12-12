//! Wallet-local backup v1. Fixed-width little-endian fields, then each
//! cosigner's complete list from index zero. Never allocate from an unchecked count.
use super::*;
use zip32::{AccountId, fingerprint::SeedFingerprint};

pub(super) fn encode(network: NetworkType, keys: &PqThresholdKeys) -> Vec<u8> {
    let mut out = b"Z48\x01".to_vec();
    out.extend([
        network_id(network),
        keys.threshold(),
        keys.batches().len() as u8,
    ]);
    for b in keys.batches() {
        out.extend(b.seed_fingerprint().to_bytes());
        out.extend(u32::from(b.account()).to_le_bytes());
        out.extend(b.script_type().to_le_bytes());
        out.push(b.profile().code());
        out.extend((b.count() as u32).to_le_bytes());
        for key in b.keys() {
            out.extend(key);
        }
    }
    out
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (head, tail) = input.split_first_chunk::<N>().ok_or(Error::InvalidBackup)?;
    *input = tail;
    Ok(*head)
}
pub(super) fn decode(network: NetworkType, mut bytes: &[u8]) -> Result<PqThresholdKeys, Error> {
    if network == NetworkType::Main || take::<4>(&mut bytes)? != *b"Z48\x01" {
        return Err(Error::InvalidBackup);
    }
    let [chain, k, n] = take(&mut bytes)?;
    if chain != network_id(network) || !(2..=20).contains(&n) {
        return Err(Error::InvalidBackup);
    }
    let mut batches = Vec::new();
    for _ in 0..n {
        let fp = SeedFingerprint::from_bytes(take(&mut bytes)?);
        let account = AccountId::try_from(u32::from_le_bytes(take(&mut bytes)?))
            .map_err(|_| Error::InvalidBackup)?;
        let script = u32::from_le_bytes(take(&mut bytes)?);
        let [mode] = take(&mut bytes)?;
        let profile = PqProfile::from_code(mode).ok_or(Error::InvalidBackup)?;
        let count = u32::from_le_bytes(take(&mut bytes)?) as usize;
        if count > bytes.len() / 40 {
            return Err(Error::InvalidBackup);
        }
        let keys = (0..count)
            .map(|_| take(&mut bytes))
            .collect::<Result<Vec<_>, _>>()?;
        batches.push(
            PqKeyBatch::new(fp, account, script, profile, PqKeyIndex::ZERO, keys)
                .map_err(|_| Error::InvalidBackup)?,
        );
    }
    if !bytes.is_empty() {
        return Err(Error::InvalidBackup);
    }
    PqThresholdKeys::new(k, batches).map_err(|_| Error::InvalidBackup)
}
