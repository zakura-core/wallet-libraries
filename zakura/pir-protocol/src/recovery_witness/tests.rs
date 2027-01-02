//! Manifests, tables and IDs, without PIR.
use super::*;
use zakura_recovery_tree::{GroupTree, HeadBlock};

const NETWORK: &str = "Testnet";

/// A tree of `notes` notes whose leaf hashes are made up but distinct and nonzero.
fn tree(notes: u32) -> GroupTree {
    let mut tree = GroupTree::new(Pool::Ironwood, LAYOUT);
    let hashes: Vec<_> = (0..notes)
        .map(|position| {
            let mut hash = [0xa5; 32];
            hash[..4].copy_from_slice(&position.to_le_bytes());
            hash
        })
        .collect();
    tree.append(0, &hashes).unwrap();
    tree
}

/// The table of every full group of `tree`.
fn table(tree: &GroupTree) -> Table {
    let groups = tree.full_groups();
    let rows = allocated_rows(groups).unwrap();
    let mut data: Vec<u8> = (0..groups)
        .flat_map(|group| encode_row(&tree.row(group).unwrap()).unwrap())
        .collect();
    data.resize(rows as usize * ROW_BYTES, 0);
    Table {
        manifest: Manifest {
            network: NETWORK.into(),
            pool: Pool::Ironwood,
            groups,
            rows,
            data_sha256: sha256(&data),
        },
        data,
    }
}

#[test]
fn heads_beyond_the_single_table_limit_are_unsupported() {
    let error = zakura_recovery_tree::HeadError::TooManyNotes(LAYOUT.max_notes(Pool::Ironwood) + 1);
    assert!(matches!(Error::from(error), Error::Unsupported));
}

#[test]
fn rows_are_allocated_in_whole_query_blocks() {
    assert_eq!(allocated_rows(0), None);
    assert_eq!(allocated_rows(1), Some(2048));
    assert_eq!(allocated_rows(2048), Some(2048));
    assert_eq!(allocated_rows(2049), Some(4096));
    assert_eq!(allocated_rows(6719), Some(8192));
    assert_eq!(allocated_rows(MAX_ROWS), Some(MAX_ROWS));
    assert_eq!(allocated_rows(MAX_ROWS + 1), None);
}

#[test]
fn manifests_round_trip_and_refuse_other_formats() {
    let manifest = table(&tree(700)).manifest;
    let mut bytes = manifest.encode().unwrap();
    bytes.extend(b"rest");
    let (parsed, rest) = Manifest::parse(&bytes).unwrap();
    assert_eq!((parsed, rest), (manifest.clone(), &b"rest"[..]));

    let unsupported = |at: usize, value: u8| {
        let mut bytes = manifest.encode().unwrap();
        bytes[at] = value;
        matches!(Manifest::parse(&bytes), Err(Error::Unsupported))
    };
    let layout_at = 6 + SCHEMA.len() + 1 + NETWORK.len() + 1;
    assert!(unsupported(0, b'X'), "magic");
    assert!(unsupported(4, 2), "version");
    assert!(unsupported(6, b'Y'), "schema");
    assert!(unsupported(layout_at, 7), "group level");
    assert!(unsupported(layout_at + 1, 15), "section level");

    for wrong in [
        Manifest {
            rows: 4096,
            ..manifest.clone()
        },
        Manifest {
            groups: 0,
            rows: 2048,
            ..manifest.clone()
        },
        Manifest {
            network: String::new(),
            ..manifest.clone()
        },
        Manifest {
            network: "n".repeat(65),
            ..manifest.clone()
        },
    ] {
        assert!(wrong.encode().is_err(), "{wrong:?}");
    }
    let encoded = manifest.encode().unwrap();
    for len in 0..encoded.len() {
        assert!(Manifest::parse(&encoded[..len]).is_err(), "{len} bytes");
    }
}

#[test]
fn tables_validate_their_rows() {
    // Two full sections, then 3 full groups and an unfinished one.
    let tree = tree(2 * 65_536 + 3 * 256 + 17);
    let table = table(&tree);
    assert_eq!(table.manifest.groups, 515);
    table.validate().unwrap();
    assert_eq!(
        decode_row(&table.data[..ROW_BYTES]).unwrap(),
        tree.row(0).unwrap()
    );

    let broken = |change: &dyn Fn(&mut Table)| {
        let mut copy = table.clone();
        change(&mut copy);
        copy.manifest.data_sha256 = sha256(&copy.data);
        copy.validate().is_err()
    };
    // A nonzero padding byte inside a covered row, or in a row past the covered groups.
    assert!(broken(&|t| t.data[USED_BYTES] = 1));
    assert!(broken(&|t| t.data[515 * ROW_BYTES + 3] = 1));
    // A row of the open section with its upper siblings, or one of a full section without.
    assert!(broken(&|t| {
        let at = 512 * ROW_BYTES + 256 * 32;
        t.data[at..at + 256].fill(1);
    }));
    assert!(broken(&|t| {
        let at = 256 * 32;
        t.data[at..at + 256].fill(0);
    }));
    assert!(broken(&|t| t.data.truncate(t.data.len() - 1)));
    // The rows changed but the digest did not.
    let mut stale = table.clone();
    stale.data[5] ^= 1;
    assert!(stale.validate().is_err());
}

#[test]
fn ids_bind_the_manifest_and_the_public_setup() {
    let manifest = table(&tree(700)).manifest;
    let session = Session {
        manifest: manifest.clone(),
        public_digest: [9; 32],
    };
    let id = session.id().unwrap();
    assert_ne!(id, NO_TABLE_ID);
    let changed = [
        Session {
            public_digest: [8; 32],
            ..session.clone()
        },
        Session {
            manifest: Manifest {
                groups: 3,
                ..manifest.clone()
            },
            ..session.clone()
        },
        Session {
            manifest: Manifest {
                network: "Mainnet".into(),
                ..manifest.clone()
            },
            ..session.clone()
        },
        Session {
            manifest: Manifest {
                pool: Pool::Orchard,
                ..manifest.clone()
            },
            ..session.clone()
        },
        Session {
            manifest: Manifest {
                data_sha256: [1; 32],
                ..manifest.clone()
            },
            ..session.clone()
        },
    ];
    for other in changed {
        assert_ne!(other.id().unwrap(), id, "{other:?}");
    }
}

#[test]
fn session_files_carry_exactly_the_public_setup() {
    let manifest = table(&tree(700)).manifest;
    let public = vec![7; PUBLIC_BYTES];
    let bytes = SessionFile::encode(&manifest, &public).unwrap();
    assert!(bytes.len() <= SessionFile::MAX_BYTES);
    let file = SessionFile::parse(&bytes).unwrap();
    assert_eq!(file.session.manifest, manifest);
    assert_eq!(file.session.public_digest, sha256(&public));
    assert_eq!(file.public, public);
    assert!(SessionFile::parse(&bytes[..bytes.len() - 1]).is_err());
    assert!(SessionFile::parse(&[bytes.as_slice(), &[0]].concat()).is_err());
    assert!(SessionFile::encode(&manifest, &public[1..]).is_err());
    let longest = Manifest {
        network: "n".repeat(64),
        ..manifest
    };
    let bytes = SessionFile::encode(&longest, &public).unwrap();
    assert_eq!(bytes.len(), SessionFile::MAX_BYTES);
}

#[test]
fn heads_name_a_table_exactly_when_a_group_is_full() {
    let head = |notes, table_id| {
        tree(notes).head(HeadBlock {
            height: 1,
            block_hash: [2; 32],
            table_id,
        })
    };
    assert_eq!(expected_table(&head(255, NO_TABLE_ID)).unwrap(), None);
    assert!(expected_table(&head(255, [3; 32])).is_err());
    assert!(expected_table(&head(256, NO_TABLE_ID)).is_err());
    assert_eq!(expected_table(&head(256, [3; 32])).unwrap(), Some([3; 32]));
}

#[test]
fn message_sizes() {
    assert_eq!(query_bytes(2048), 52 + 13_824 + 7_168);
    assert_eq!(query_bytes(8192), 42_548);
    assert_eq!(query_bytes(65_536), 243_252);
    assert_eq!(RESPONSE_BYTES, 12_852);
    assert_eq!(PUBLIC_BYTES, 56_320);
}
