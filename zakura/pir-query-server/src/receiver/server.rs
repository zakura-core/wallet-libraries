//! The receiver evaluator: P8 directory and companion tables, each prepared on its
//! own. HTTP admission and concurrency limits belong to the service.
use super::*;
use crate::byte_table::{Database, Prepared, Refusal, Selection, Shape};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zakura_pir_protocol::receiver::{
    Hash,
    native::{MAGIC, profile},
    session::{Error, HEADER_BYTES},
};
#[cfg(test)]
use {crate::native::Q, zakura_pir_protocol::receiver::native::COLS};

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Malformed => Error::Malformed,
            Refusal::Revision => Error::Revision,
            Refusal::Pir => Error::Pir,
        }
    }
}

/// Prepares `data`, already validated, for a table of `M`'s kind and shape. A directory
/// query covers every row; a companion query every row or exactly its `query_rows` prefix.
fn prepare_rows<M: Table>(manifest: &M, data: Vec<u8>) -> Result<Prepared, Error> {
    let profile = profile(M::KIND, manifest.rows())?;
    let selection = match M::KIND {
        Kind::Directory => Selection::All,
        Kind::Companion => Selection::AllOrPrefix(manifest.query_rows()),
    };
    let database = Database::new(profile.rows, &data)?;
    drop(data);
    let shape = Shape {
        rows: profile.rows,
        masks: &profile.masks,
        setup: &profile.setup,
        magic: MAGIC,
        header_bytes: HEADER_BYTES,
        selection,
    };
    Ok(Prepared::new(shape, database)?)
}

/// A prepared directory or companion and its session.
#[derive(Clone)]
pub struct Server<M> {
    session: Session<M>,
    id: Hash,
    prepared: Arc<Prepared>,
}

impl Server<Directory> {
    /// Checks the whole directory with [`DirectoryTable::validate`], then
    /// prepares it. Returns its entries for preparing companions against it.
    pub fn directory(table: DirectoryTable) -> Result<(Self, Vec<Entry>), Error> {
        let entries = table.validate()?;
        Ok((Self::prepare(table.manifest, table.data)?, entries))
    }
}

impl Server<Companion> {
    /// Checks the whole companion against `directory` and its `entries` with
    /// [`CompanionTable::validate`], including the zero suffix past
    /// `query_rows`, then prepares it.
    pub fn companion(
        table: CompanionTable,
        directory: &Directory,
        entries: &[Entry],
    ) -> Result<Self, Error> {
        table.validate(directory, entries)?;
        Self::prepare(table.manifest, table.data)
    }
}

impl<M: Table> Server<M> {
    /// Prepares validated rows and derives their session.
    fn prepare(manifest: M, data: Vec<u8>) -> Result<Self, Error> {
        let prepared = Arc::new(prepare_rows(&manifest, data)?);
        let session = Session {
            manifest,
            public_digest: Sha256::digest(prepared.public()).into(),
        };
        Ok(Self {
            id: session.id()?,
            session,
            prepared,
        })
    }

    /// The session clients fetch.
    pub fn session(&self) -> &Session<M> {
        &self.session
    }

    /// The session ID, [`Session::id`] of [`Self::session`].
    pub fn id(&self) -> Hash {
        self.id
    }

    /// The public setup clients download once per session.
    pub fn public(&self) -> &[u8] {
        self.prepared.public()
    }

    /// Answers one encrypted query for this session, refusing any other length
    /// or session.
    pub fn respond(&self, body: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.prepared.respond(&self.id, body)?)
    }
}

#[cfg(test)]
mod tests;
