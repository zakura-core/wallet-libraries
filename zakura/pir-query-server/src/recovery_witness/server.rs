//! The recovery witness evaluators: [`Server`] holds the one table of an Ironwood tree, and
//! [`SetServer`] the tables a Sapling or Orchard tree is split over. HTTP
//! admission, concurrency limits and how long old tables stay are the service's.
use super::{Error, Session, SessionFile, Table, native::profile};
use crate::byte_table::{Database, Prepared, Refusal, Selection, Shape};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zakura_pir_protocol::recovery_witness::{HEADER_BYTES, MAGIC};

mod set;
pub use set::SetServer;

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Malformed => Error::Malformed,
            Refusal::Revision => Error::Revision,
            Refusal::Pir => Error::Pir,
        }
    }
}

/// A prepared table and its session.
#[derive(Clone)]
pub struct Server {
    session: Session,
    id: [u8; 32],
    prepared: Arc<Prepared>,
}

impl Server {
    /// Checks the whole table with [`Table::validate`], then prepares it. Every query covers
    /// all allocated rows.
    ///
    /// The table ID it derives is the one the publisher's head names for the same rows.
    pub fn new(table: Table) -> Result<Self, Error> {
        table.validate()?;
        let profile = profile(table.manifest.rows)?;
        let database = Database::new(profile.rows, &table.data)?;
        drop(table.data);
        let shape = Shape {
            rows: profile.rows,
            masks: &profile.masks,
            setup: &profile.setup,
            magic: MAGIC,
            header_bytes: HEADER_BYTES,
            selection: Selection::All,
        };
        let prepared = Arc::new(Prepared::new(shape, database)?);
        let session = Session {
            manifest: table.manifest,
            public_digest: Sha256::digest(prepared.public()).into(),
        };
        Ok(Self {
            id: session.id()?,
            session,
            prepared,
        })
    }

    /// The table's manifest and public setup digest.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// The table ID, [`Session::id`] of [`Self::session`].
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// The public setup clients download once per table.
    pub fn public(&self) -> &[u8] {
        self.prepared.public()
    }

    /// What `/recovery-witness/v1/public/{table}` serves.
    pub fn session_file(&self) -> Vec<u8> {
        SessionFile::encode(&self.session.manifest, self.public())
            .expect("a prepared table has a valid manifest and a public setup of the exact length")
    }

    /// Answers one encrypted query for this table, refusing another table's
    /// ([`Error::Revision`]) and any other framing or length ([`Error::Malformed`]).
    pub fn respond(&self, body: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.prepared.respond(&self.id, body)?)
    }
}

#[cfg(test)]
mod tests;
