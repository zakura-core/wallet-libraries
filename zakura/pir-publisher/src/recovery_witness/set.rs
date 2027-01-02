//! Publication of a Sapling or Orchard tree, whose rows are split over several tables.
use super::*;
use zakura_pir_protocol::recovery_witness::Split;

impl NoteTree {
    /// The rows of every full group, split over their tables, or `None` if no group is full.
    ///
    /// This copies all rows, about 41 bytes for each note. Ironwood uses [`rows`](Self::rows),
    /// and gets `None` here.
    pub fn set_rows(&self) -> Option<SetRows> {
        if self.pool == Pool::Ironwood {
            return None;
        }
        let split = Split::new(self.tree.full_groups())?;
        let data: Vec<_> = (0..split.tables())
            .map(|table| self.copy_rows(split.covered(table), split.rows()))
            .collect();
        Some(SetRows {
            manifest: SetManifest {
                network: self.network.clone(),
                pool: self.pool,
                groups: split.groups(),
                data_sha256: data.iter().map(|data| sha256(data)).collect(),
            },
            data,
            stamp: self.stamp,
        })
    }

    /// The head of the present tree, as [`head`](Self::head) makes it for a single table.
    pub fn set_head(
        &self,
        set: Option<&BuiltSet>,
        height: u32,
        block_hash: BlockHash,
    ) -> Result<Head, PublishError> {
        let set = set.map(|set| (set.manifest.groups, set.stamp, set.id));
        self.head_naming(set, height, block_hash)
    }
}

/// The rows of a tree's full groups, copied out so that their tables can be built while the
/// tree moves on.
pub struct SetRows {
    manifest: SetManifest,
    data: Vec<Vec<u8>>,
    stamp: Stamp,
}

impl SetRows {
    /// The manifest the set will have.
    pub fn manifest(&self) -> &SetManifest {
        &self.manifest
    }

    /// Checks the rows, prepares the public setup of each table and derives the ID of the set.
    ///
    /// `known` may return the public setup an earlier build made for a table with the same number
    /// of rows and the same SHA-256 of its rows. As a new group usually changes only the last
    /// table, this leaves one to prepare, which takes up to about 22 seconds on a laptop-class
    /// machine. Query servers derive the ID themselves, so they refuse a set with a wrong setup.
    pub fn build(
        self,
        mut known: impl FnMut(u32, &[u8; 32]) -> Option<Vec<u8>>,
    ) -> Result<BuiltSet, Error> {
        let Self {
            manifest,
            data,
            stamp,
        } = self;
        let profile = profile(manifest.split()?.rows())?;
        let mut publics = Vec::with_capacity(data.len());
        for (table, data) in data.iter().enumerate() {
            manifest.validate_table(table, data)?;
            let earlier = known(profile.rows as u32, &manifest.data_sha256[table])
                .filter(|public| public.len() == PUBLIC_BYTES);
            publics.push(match earlier {
                Some(public) => public,
                None => {
                    let columns = byte_columns(profile.rows, data).map_err(|_| Error::Pir)?;
                    prepare_byte_table(profile.rows, &columns, &profile.masks, &profile.setup)
                        .map_err(|_| Error::Pir)?
                        .0
                }
            });
        }
        let session = SetSession {
            public_digests: publics.iter().map(|public| sha256(public)).collect(),
            manifest,
        };
        Ok(BuiltSet {
            id: session.id()?,
            manifest: session.manifest,
            publics,
            data,
            stamp,
        })
    }
}

/// A set of tables with their public setups and ID, ready to be served.
pub struct BuiltSet {
    manifest: SetManifest,
    publics: Vec<Vec<u8>>,
    data: Vec<Vec<u8>>,
    id: [u8; 32],
    stamp: Stamp,
}

impl BuiltSet {
    /// The ID heads carry and queries name.
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// What the tables cover.
    pub fn manifest(&self) -> &SetManifest {
        &self.manifest
    }

    /// The public setup of each table.
    pub fn publics(&self) -> &[Vec<u8>] {
        &self.publics
    }

    /// Takes the rows of each table out, for the publisher to store. Heads need only the rest,
    /// so this frees most of the memory.
    pub fn take_tables(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.data)
    }
}
