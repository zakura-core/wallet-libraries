use super::{
    CheckedHead, Error, HEADER_BYTES, LAYOUT, MAGIC, RESPONSE_BYTES, Session, SessionFile,
    expected_table,
    native::{COLS, Profile, profile},
};
use crate::native::{NativeSecret, P8, ProfileClientExt as _};
use rand::{Rng, rngs::OsRng};
use std::{num::NonZeroU16, sync::Arc};

/// A PIR session for the table one head names.
#[derive(Clone)]
pub struct Client<'a> {
    pub(super) head: CheckedHead<'a>,
    pub(super) min_queries: NonZeroU16,
    session: Session,
    id: [u8; 32],
    profile: &'static Profile,
    public: Arc<Vec<u8>>,
}

/// One fresh encryption of a row selection, consumed when its response is decoded. Contains
/// ephemeral secrets.
pub(crate) struct Query {
    pub(crate) body: Vec<u8>,
    secret: NativeSecret,
}

impl<'a> Client<'a> {
    /// Opens a session from the served [`SessionFile`] of the table `head` names.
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
        let SessionFile { session, public } = SessionFile::parse(file)?;
        let manifest = &session.manifest;
        if manifest.network != network
            || manifest.pool != head.pool()
            || manifest.groups != head.table_groups()
            || session.id()? != expected
        {
            return Err(Error::Revision);
        }
        Ok(Self {
            head: *head,
            min_queries: NonZeroU16::MIN,
            profile: profile(manifest.rows)?,
            id: expected,
            session,
            public: Arc::new(public),
        })
    }

    /// Sets the minimum total queries per batch before rounding up to a power of two.
    /// The server sees the batch size. The default of one leaves single groups unpadded.
    /// A minimum of four gives one through four groups the same query count.
    pub fn with_min_queries(mut self, min_queries: NonZeroU16) -> Self {
        self.min_queries = min_queries;
        self
    }

    /// The table ID every query names.
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// The table's manifest and public setup digest.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// The groups the table covers: `0` to this minus one.
    pub fn groups(&self) -> u32 {
        self.session.manifest.groups
    }

    /// A fresh encrypted request for `row` of the allocated rows, with the session header and
    /// a fresh nonce. The selection stays inside the encryption, and every call encrypts anew,
    /// so a retry never repeats ciphertext.
    pub(crate) fn query(&self, row: u32) -> Result<Query, Error> {
        let rows = self.session.manifest.rows;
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
        let mut body = MAGIC.to_vec();
        body.extend(self.id);
        body.extend(OsRng.r#gen::<[u8; 16]>());
        body.extend(upload);
        Ok(Query { body, secret })
    }

    /// Checks that `response` answers `query`: its exact length and echoed header.
    fn check_response(query: &Query, response: &[u8]) -> Result<(), Error> {
        if response.len() != RESPONSE_BYTES
            || response[..HEADER_BYTES] != query.body[..HEADER_BYTES]
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// The row bytes the answer to `query` carries, refusing another request's response. The
    /// bytes are untrusted.
    pub(crate) fn decode(&self, query: Query, response: &[u8]) -> Result<Vec<u8>, Error> {
        Self::check_response(&query, response)?;
        P8.decode_cols(&query.secret, &self.public, &response[HEADER_BYTES..], COLS)
            .map_err(|_| Error::Pir)
    }
}

#[cfg(test)]
mod tests;
