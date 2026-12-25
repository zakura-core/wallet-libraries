//! A table's PIR session, its ID and the file that publishes it.
use super::{Error, Manifest, PUBLIC_BYTES, sha256};
use sha2::{Digest, Sha256};

const ID_DOMAIN: &[u8] = b"zakura-recovery-witness-pir/v1/table\0";

/// A table's PIR session: its manifest and the digest of its public setup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub manifest: Manifest,
    pub public_digest: [u8; 32],
}

impl Session {
    /// The table ID that heads carry and every request names: a domain-separated SHA-256 of
    /// the encoded manifest and the public setup digest. It is never [`super::NO_TABLE_ID`].
    pub fn id(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::new()
            .chain_update(ID_DOMAIN)
            .chain_update(self.manifest.encode()?)
            .chain_update(self.public_digest)
            .finalize()
            .into())
    }
}

/// What `/recovery-witness/v1/public/{table}` serves: the encoded manifest, then exactly
/// [`PUBLIC_BYTES`] of public setup.
pub struct SessionFile {
    pub session: Session,
    pub public: Vec<u8>,
}

impl SessionFile {
    /// The served bytes.
    pub fn encode(manifest: &Manifest, public: &[u8]) -> Result<Vec<u8>, Error> {
        if public.len() != PUBLIC_BYTES {
            return Err(Error::Malformed);
        }
        let mut bytes = manifest.encode()?;
        bytes.extend(public);
        Ok(bytes)
    }

    /// Reads served bytes. The caller compares [`Session::id`] with the ID it expects.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (manifest, public) = Manifest::parse(bytes)?;
        if public.len() != PUBLIC_BYTES {
            return Err(Error::Malformed);
        }
        Ok(Self {
            session: Session {
                manifest,
                public_digest: sha256(public),
            },
            public: public.to_vec(),
        })
    }

    /// The longest served file: a manifest with a 64-byte network name, then the setup.
    pub const MAX_BYTES: usize =
        4 + 1 + 1 + super::SCHEMA.len() + 1 + 64 + 3 + 8 + 32 + PUBLIC_BYTES;
}
