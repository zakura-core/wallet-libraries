//! Verify a leftmost transaction commitment against an authenticated block.
use super::{Error, Frontier, Result};
use zakura_chain::{
    block::{Header, MAX_SERIALIZED_HEADER_BYTES, merkle::hash_txid_pair},
    serialization::{ZcashDeserialize, ZcashSerialize},
};
use zcash_client_backend::proto::service::ConsensusBranchProof;
use zcash_protocol::constants::{V5_VERSION_GROUP_ID, V6_VERSION_GROUP_ID, V7_VERSION_GROUP_ID};

pub(super) fn decode(bytes: &[u8]) -> Result<Header> {
    if bytes.len() > MAX_SERIALIZED_HEADER_BYTES {
        return Err(Error::Header);
    }
    let header = Header::zcash_deserialize(bytes).map_err(|_| Error::Header)?;
    if header.zcash_serialize_to_vec().map_err(|_| Error::Header)? != bytes {
        return Err(Error::Header);
    }
    Ok(header)
}

fn digest(domain: &[u8; 16], pieces: impl IntoIterator<Item = impl AsRef<[u8]>>) -> [u8; 32] {
    let mut state = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(domain)
        .to_state();
    for piece in pieces {
        state.update(piece.as_ref());
    }
    let mut hash = [0; 32];
    hash.copy_from_slice(state.finalize().as_bytes());
    hash
}

fn word(bytes: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| Error::Proof)?,
    ))
}

pub(super) fn verify(proof: &ConsensusBranchProof, tip: Frontier) -> Result<u32> {
    let block = decode(&proof.block_header)?;
    let header = &proof.coinbase_header;
    if block.hash() != tip.hash
        || !matches!(header.len(), 16 | 20)
        || proof.merkle_siblings.len() > 32
    {
        return Err(Error::Proof);
    }
    let (len, count, tag) = match (word(&header[..4])?, word(&header[4..8])?) {
        (0x80000005, V5_VERSION_GROUP_ID) => (20, 3, b"ZTxIdHeadersHash"),
        (0x80000006, V6_VERSION_GROUP_ID) => (20, 4, b"ZTxIdHeadersHash"),
        (0x80000007, V7_VERSION_GROUP_ID) => (16, 2, b"ZTxIdHeadersH_v7"),
        _ => return Err(Error::Unsupported),
    };
    let children = &proof.txid_component_digests;
    if header.len() != len
        || word(&header[len - 4..])? != tip.height.0
        || children.len() != count
        || children
            .iter()
            .chain(&proof.merkle_siblings)
            .any(|bytes| bytes.len() != 32)
    {
        return Err(Error::Proof);
    }
    let mut domain = *b"ZcashTxHash_0000";
    domain[12..].copy_from_slice(&header[8..12]);
    let first = digest(tag, [header]);
    let mut current = digest(
        &domain,
        std::iter::once(first.as_slice()).chain(children.iter().map(Vec::as_slice)),
    );
    for sibling in &proof.merkle_siblings {
        current = hash_txid_pair(
            &current,
            sibling.as_slice().try_into().map_err(|_| Error::Proof)?,
        );
    }
    if current != block.merkle_root.0 {
        return Err(Error::Proof);
    }
    word(&header[8..12])
}
