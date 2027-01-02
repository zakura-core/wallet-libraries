use super::{
    CheckedHead, Error, HEADER_BYTES, LAYOUT, MAGIC, Pool, SET_MAGIC, SessionFile, SetSessionFile,
    Split, TABLE_RESPONSE_BYTES, expected_table,
    native::{COLS, Profile, profile},
    set_response_bytes,
};
use crate::native::{NativeSecret, P8, ProfileClientExt as _};
use rand::{Rng, rngs::OsRng};
use std::{num::NonZeroU16, sync::Arc};

/// A PIR session for the table one head names, or for the set of tables of a Sapling or Orchard
/// head.
#[derive(Clone)]
pub struct Client<'a> {
    pub(super) head: CheckedHead<'a>,
    pub(super) min_queries: NonZeroU16,
    /// How the groups are divided into tables. An Ironwood tree has one.
    pub(super) split: Split,
    magic: &'static [u8; 4],
    id: [u8; 32],
    profile: &'static Profile,
    /// The public setup of each table.
    publics: Arc<Vec<Vec<u8>>>,
}

/// One fresh encryption of a row selection, consumed when its response is decoded. Contains
/// ephemeral secrets.
pub(crate) struct Query {
    pub(crate) body: Vec<u8>,
    secret: NativeSecret,
}

impl<'a> Client<'a> {
    /// Opens a session from the served file of what `head` names: a [`SessionFile`] for Ironwood,
    /// a [`SetSessionFile`] for Sapling and Orchard.
    ///
    /// `head` has to have passed the wallet's comparison with its own chain source first. The
    /// file has to be for `network` and the head's pool, cover exactly the head's full groups,
    /// and derive the table ID the head carries; any other file is [`Error::Revision`]. A head
    /// without a full group is [`Error::NoTable`].
    pub fn open(head: &CheckedHead<'a>, network: &str, file: &[u8]) -> Result<Self, Error> {
        let expected = expected_table(head)?.ok_or(Error::NoTable)?;
        if head.layout() != LAYOUT {
            return Err(Error::Unsupported);
        }
        let (magic, id, (served_network, pool, groups), publics) = match head.pool() {
            Pool::Ironwood => {
                let SessionFile { session, public } = SessionFile::parse(file)?;
                let id = session.id()?;
                let manifest = session.manifest;
                let covers = (manifest.network, manifest.pool, manifest.groups);
                (MAGIC, id, covers, vec![public])
            }
            Pool::Sapling | Pool::Orchard => {
                let SetSessionFile { session, publics } = SetSessionFile::parse(file)?;
                let id = session.id()?;
                let manifest = session.manifest;
                let covers = (manifest.network, manifest.pool, manifest.groups);
                (SET_MAGIC, id, covers, publics)
            }
        };
        if served_network != network
            || pool != head.pool()
            || groups != head.table_groups()
            || id != expected
        {
            return Err(Error::Revision);
        }
        // Both files state the rows and tables that follow from their groups.
        let split = Split::new(groups)
            .filter(|split| split.tables() == publics.len())
            .ok_or(Error::Malformed)?;
        Ok(Self {
            head: *head,
            min_queries: NonZeroU16::MIN,
            split,
            magic,
            id,
            profile: profile(split.rows())?,
            publics: Arc::new(publics),
        })
    }

    /// Sets the minimum total queries per batch before rounding up to a power of two.
    /// The server sees the batch size. The default of one leaves single groups unpadded.
    /// A minimum of four gives one through four groups the same query count.
    pub fn with_min_queries(mut self, min_queries: NonZeroU16) -> Self {
        self.min_queries = min_queries;
        self
    }

    /// The ID of the table or set, which every query names.
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// How the groups are divided into tables of equal length. An Ironwood tree has one table.
    pub fn split(&self) -> Split {
        self.split
    }

    /// The groups the tables cover: `0` to this minus one.
    pub fn groups(&self) -> u32 {
        self.split.groups()
    }

    /// The exact length of every answer.
    pub fn response_bytes(&self) -> usize {
        set_response_bytes(self.split.tables())
    }

    /// A fresh encrypted request for `row` of every table's allocated rows, with the session header and
    /// a fresh nonce. The selection stays inside the encryption, and every call encrypts anew,
    /// so a retry never repeats ciphertext.
    pub(crate) fn query(&self, row: u32) -> Result<Query, Error> {
        let rows = self.split.rows();
        if row >= rows {
            return Err(Error::NotCovered(row));
        }
        let (secret, upload) = P8
            .prepare(
                &self.profile.setup,
                &self.profile.masks,
                rows as usize,
                row as usize,
            )
            .map_err(|_| Error::Pir)?;
        let mut body = self.magic.to_vec();
        body.extend(self.id);
        body.extend(OsRng.r#gen::<[u8; 16]>());
        body.extend(upload);
        Ok(Query { body, secret })
    }

    /// Checks that `response` answers `query`: its exact length and echoed header.
    fn check_response(&self, query: &Query, response: &[u8]) -> Result<(), Error> {
        if response.len() != self.response_bytes()
            || response[..HEADER_BYTES] != query.body[..HEADER_BYTES]
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// The row bytes the answer to `query` carries from each table, in order, refusing another
    /// request's response. The bytes are untrusted.
    pub(crate) fn decode(&self, query: Query, response: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        self.check_response(&query, response)?;
        response[HEADER_BYTES..]
            .as_chunks::<TABLE_RESPONSE_BYTES>()
            .0
            .iter()
            .zip(self.publics.iter())
            .map(|(answer, public)| {
                P8.decode_cols(&query.secret, public, answer, COLS)
                    .map_err(|_| Error::Pir)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
