//! The evaluator for a Sapling or Orchard tree, whose rows are split over several tables.
use super::*;
use zakura_pir_protocol::recovery_witness::{SET_MAGIC, SetManifest, SetSession, SetSessionFile};

/// A prepared set of tables and its session. Clones share the tables.
#[derive(Clone)]
pub struct SetServer {
    session: SetSession,
    id: [u8; 32],
    tables: Vec<Arc<Prepared>>,
}

impl SetServer {
    /// Checks and prepares the tables `manifest` names, one after another, so that only one
    /// table's rows are held twice at a time. `load` returns the rows of a table.
    ///
    /// A table that `earlier` already holds, with the same rows for the same groups, is shared
    /// with it and not loaded. As a new group usually changes only the last table, a server that
    /// follows the chain prepares one table for each new set.
    ///
    /// The ID it derives is the one the publisher's head names for the same rows.
    pub fn new<E: From<Error>>(
        manifest: SetManifest,
        earlier: Option<&Self>,
        mut load: impl FnMut(usize) -> Result<Vec<u8>, E>,
    ) -> Result<Self, E> {
        let split = manifest.split()?;
        let profile = profile(split.rows())?;
        let mut tables = Vec::with_capacity(split.tables());
        for table in 0..split.tables() {
            if let Some(shared) = earlier.and_then(|earlier| earlier.shared(&manifest, table)) {
                tables.push(shared);
                continue;
            }
            let data = load(table)?;
            manifest.validate_table(table, &data)?;
            let database = Database::new(profile.rows, &data).map_err(Error::from)?;
            drop(data);
            let shape = Shape {
                rows: profile.rows,
                masks: &profile.masks,
                setup: &profile.setup,
                magic: SET_MAGIC,
                header_bytes: HEADER_BYTES,
                selection: Selection::All,
            };
            tables.push(Arc::new(
                Prepared::new(shape, database).map_err(Error::from)?,
            ));
        }
        let session = SetSession {
            public_digests: tables
                .iter()
                .map(|table| Sha256::digest(table.public()).into())
                .collect(),
            manifest,
        };
        Ok(Self {
            id: session.id()?,
            session,
            tables,
        })
    }

    /// This server's table `table`, if `manifest` has the same one.
    fn shared(&self, manifest: &SetManifest, table: usize) -> Option<Arc<Prepared>> {
        let own = &self.session.manifest;
        let (split, own_split) = (manifest.split().ok()?, own.split().ok()?);
        let same = (&own.network, own.pool) == (&manifest.network, manifest.pool)
            && own_split.rows() == split.rows()
            && own_split.covered(table) == split.covered(table)
            && own.data_sha256.get(table)? == manifest.data_sha256.get(table)?;
        same.then(|| self.tables[table].clone())
    }

    /// The set's manifest and public setup digests.
    pub fn session(&self) -> &SetSession {
        &self.session
    }

    /// The set's ID, [`SetSession::id`] of [`Self::session`].
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// What `/recovery-witness/v1/{pool}/public/{set}` serves.
    pub fn session_file(&self) -> Vec<u8> {
        SetSessionFile::encode(
            &self.session.manifest,
            self.tables.iter().map(|table| table.public()),
        )
        .expect("a prepared set has a valid manifest and public setups of the exact length")
    }

    /// Answers one encrypted query from every table, so that the query does not show which one
    /// the wallet needs. It refuses what [`Server::respond`] refuses.
    pub fn respond(&self, body: &[u8]) -> Result<Vec<u8>, Error> {
        let first = self.tables.first().expect("a set has at least one table");
        let tables = self.tables.iter().map(Arc::as_ref);
        Ok(first.respond_with(tables, &self.id, body)?)
    }
}
