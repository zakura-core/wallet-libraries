//! Raw transparent scripts and post-quantum lookup keys as filter and table elements.

use std::borrow::Cow;

/// A raw locking script, exactly as it appears in the block.
///
/// Filter elements are raw script bytes. They are never addresses, address
/// text, transaction identifiers or outpoints, and they are never normalized,
/// so a nonstandard or unparseable script is still a valid element.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScriptBytes(pub Vec<u8>);

/// `OP_RETURN`. An output whose script *begins* with this opcode is provably
/// unspendable and is excluded from the filter.
pub const OP_RETURN: u8 = 0x6a;

/// Byte width of a post-quantum transparent lookup key:
/// `format (1 B) || scheme (1 B) || commitment (32 B)`.
pub const PQ_LOOKUP_KEY_BYTES: usize = 34;

/// Format byte for the initial ZIP 273 / Bonsai post-quantum lookup key.
pub const PQ_LOOKUP_KEY_FORMAT_V0: u8 = 0x00;

/// Canonical byte width of a post-quantum key in shared table/filter namespaces:
/// `OP_RETURN (1 B discriminator) || format (1 B) || scheme (1 B) || commitment (32 B)`.
///
/// No valid legacy filter/table element may begin with `OP_RETURN` (`0x6a`), so
/// prefixing PQ keys with `0x6a` keeps the legacy and PQ byte namespaces
/// strictly disjoint inside shared GCS filters, choice tables, bucket placement,
/// and client stores while staying within `MAX_SCRIPT_BYTES` (40).
pub const PQ_TABLE_KEY_BYTES: usize = 1 + PQ_LOOKUP_KEY_BYTES;

impl ScriptBytes {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether this script's *first* opcode byte is `OP_RETURN`.
    ///
    /// Only the first byte counts. A script that merely contains `0x6a` at some
    /// later offset — inside a pushed data payload, say — is an ordinary
    /// script and must still be included.
    pub fn is_op_return(&self) -> bool {
        self.0.first() == Some(&OP_RETURN)
    }

    /// Whether this script belongs in a filter's element set at all.
    pub fn is_filter_element(&self) -> bool {
        !self.is_empty() && !self.is_op_return()
    }
}

impl AsRef<[u8]> for ScriptBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A 34-byte post-quantum transparent lookup key: `format || scheme || commitment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqLookupKey(pub [u8; PQ_LOOKUP_KEY_BYTES]);

impl PqLookupKey {
    /// Builds a PQ lookup key from its format byte, scheme identifier, and 32-byte commitment.
    pub fn new(format: u8, scheme: u8, commitment: [u8; 32]) -> Self {
        let mut bytes = [0u8; PQ_LOOKUP_KEY_BYTES];
        bytes[0] = format;
        bytes[1] = scheme;
        bytes[2..].copy_from_slice(&commitment);
        Self(bytes)
    }

    /// Wraps raw 34-byte `format || scheme || commitment` bytes.
    pub fn from_bytes(bytes: [u8; PQ_LOOKUP_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Parses a 34-byte slice into a PQ lookup key.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; PQ_LOOKUP_KEY_BYTES] {
        &self.0
    }

    pub fn format(&self) -> u8 {
        self.0[0]
    }

    pub fn scheme(&self) -> u8 {
        self.0[1]
    }

    pub fn commitment(&self) -> &[u8; 32] {
        self.0[2..].try_into().expect("32 bytes")
    }

    /// Canonical 35-byte table/filter key (`OP_RETURN || format || scheme || commitment`).
    pub fn to_table_key(&self) -> [u8; PQ_TABLE_KEY_BYTES] {
        let mut bytes = [0u8; PQ_TABLE_KEY_BYTES];
        bytes[0] = OP_RETURN;
        bytes[1..].copy_from_slice(&self.0);
        bytes
    }
}

/// A transparent PIR lookup key: either a legacy locking script or a 34-byte
/// post-quantum output key (`format || scheme || commitment`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LookupKey {
    Legacy(ScriptBytes),
    Pq(PqLookupKey),
}

impl LookupKey {
    /// Wraps a legacy locking script.
    pub fn legacy(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Legacy(ScriptBytes::new(bytes))
    }

    /// Wraps a 34-byte PQ lookup key (`format || scheme || commitment`).
    pub fn pq(format: u8, scheme: u8, commitment: [u8; 32]) -> Self {
        Self::Pq(PqLookupKey::new(format, scheme, commitment))
    }

    /// Whether this key identifies a post-quantum transparent output.
    pub fn is_pq(&self) -> bool {
        matches!(self, Self::Pq(_))
    }

    /// Whether this key belongs in a shard filter and directory.
    ///
    /// Legacy scripts follow BIP 158 exclusion (empty and leading `OP_RETURN`
    /// scripts are excluded); every PQ lookup key is included.
    pub fn is_filter_element(&self) -> bool {
        match self {
            Self::Legacy(script) => script.is_filter_element(),
            Self::Pq(_) => true,
        }
    }

    /// Raw payload bytes: the locking script for legacy keys, or the 34-byte
    /// `format || scheme || commitment` for PQ keys.
    pub fn raw_bytes(&self) -> &[u8] {
        match self {
            Self::Legacy(script) => script.as_slice(),
            Self::Pq(key) => key.as_bytes(),
        }
    }

    /// Canonical table/filter key bytes used in shared namespaces (range GCS
    /// filters, choice tables, bucket placement, and client engine stores).
    ///
    /// Returns `None` for legacy scripts that are not filter elements (empty or
    /// starting with `OP_RETURN`), guaranteeing strict domain separation between
    /// legacy scripts and PQ keys.
    pub fn to_table_key(&self) -> Option<Cow<'_, [u8]>> {
        match self {
            Self::Legacy(script) if script.is_filter_element() => {
                Some(Cow::Borrowed(script.as_slice()))
            }
            Self::Legacy(_) => None,
            Self::Pq(key) => Some(Cow::Owned(key.to_table_key().to_vec())),
        }
    }

    /// Parses a canonical table/filter key back into its typed [`LookupKey`].
    ///
    /// Returns `None` for empty keys or malformed `OP_RETURN`-prefixed slices
    /// whose length is not [`PQ_TABLE_KEY_BYTES`].
    pub fn from_table_key(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        if bytes[0] == OP_RETURN {
            if bytes.len() != PQ_TABLE_KEY_BYTES {
                return None;
            }
            return PqLookupKey::from_slice(&bytes[1..]).map(Self::Pq);
        }
        Some(Self::Legacy(ScriptBytes::new(bytes.to_vec())))
    }
}

impl From<ScriptBytes> for LookupKey {
    fn from(script: ScriptBytes) -> Self {
        Self::Legacy(script)
    }
}

impl From<PqLookupKey> for LookupKey {
    fn from(key: PqLookupKey) -> Self {
        Self::Pq(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_leading_op_return_byte_excludes_a_script() {
        assert!(ScriptBytes::new(vec![0x6a]).is_op_return());
        assert!(ScriptBytes::new(vec![0x6a, 0x01, 0x02]).is_op_return());
        // A pushed payload that happens to contain 0x6a is a spendable script.
        assert!(!ScriptBytes::new(vec![0x76, 0xa9, 0x6a, 0x88, 0xac]).is_op_return());
        assert!(!ScriptBytes::new(vec![0x00, 0x6a]).is_op_return());
    }

    #[test]
    fn empty_and_op_return_scripts_are_not_elements() {
        assert!(!ScriptBytes::new(vec![]).is_filter_element());
        assert!(!ScriptBytes::new(vec![0x6a, 0x05]).is_filter_element());
        assert!(ScriptBytes::new(vec![0x76, 0xa9]).is_filter_element());
    }

    #[test]
    fn crafted_legacy_script_never_collides_with_pq_lookup_key() {
        let commitment = [0xab; 32];
        let pq = LookupKey::pq(PQ_LOOKUP_KEY_FORMAT_V0, 1, commitment);
        let crafted_same_34 = LookupKey::legacy(pq.raw_bytes().to_vec());

        assert_eq!(pq.raw_bytes(), crafted_same_34.raw_bytes());
        let pq_table = pq.to_table_key().expect("pq table key");
        let legacy_table = crafted_same_34.to_table_key().expect("legacy table key");
        assert_ne!(pq_table.as_ref(), legacy_table.as_ref());
        assert_eq!(LookupKey::from_table_key(&pq_table), Some(pq.clone()));
        assert_eq!(
            LookupKey::from_table_key(&legacy_table),
            Some(crafted_same_34)
        );

        // A crafted 35-byte OP_RETURN legacy script matching pq's table bytes is
        // rejected as a legacy filter element and can never enter the table.
        let crafted_op_return = LookupKey::legacy(pq_table.into_owned());
        assert!(!crafted_op_return.is_filter_element());
        assert!(crafted_op_return.to_table_key().is_none());
        assert!(LookupKey::from_table_key(&[]).is_none());
        assert!(LookupKey::from_table_key(&[OP_RETURN, 0x00, 0x01]).is_none());
    }
}
