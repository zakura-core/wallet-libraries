//! Receiver identities and grants from authenticated ZIP 316 viewing exports.
//! A source identifier is local pairing state supplied by the application.
//! It cannot be inferred from an incoming key or a cosigner fingerprint.
use super::{
    AccountUuid, BorrowMut, Connection, NetworkType, Parameters, SqliteClientError, WalletDb,
    invalid, network_id, params, wallet,
};
use rusqlite::Transaction;
use std::collections::BTreeMap;
use zcash_address::unified::{Encoding, Ufvk, Uivk, pq_viewing::Full};

type Result<T> = std::result::Result<T, SqliteClientError>;

/// Verified account or policy identity, stable across redactions and reordering.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Source(pub [u8; 32]);

fn agree(changed: usize) -> Result<()> {
    if changed != 1 {
        return Err(invalid("conflicting PQ viewing export"));
    }
    Ok(())
}

fn store_key(
    tx: &Transaction<'_>,
    account: i64,
    slot: usize,
    child: Option<u32>,
    key: &[u8; 40],
) -> Result<()> {
    agree(tx.execute(
        "INSERT INTO pq_watch_keys(account_id,slot,child,public_key) VALUES(?1,?2,?3,?4)
 ON CONFLICT(account_id,public_key) DO UPDATE SET child=coalesce(child,excluded.child)
 WHERE slot=excluded.slot AND (child IS NULL OR excluded.child IS NULL OR child=excluded.child)",
        params![account, slot, child, key.as_slice()],
    )?)
}
fn store_receiver(
    tx: &Transaction<'_>,
    account: i64,
    receiver: &[u8; 33],
    child: Option<u32>,
    grant: bool,
) -> Result<()> {
    agree(tx.execute("INSERT INTO pq_watch(account_id,receiver,child,authorized) VALUES(?1,?2,?3,?4)
 ON CONFLICT(account_id,receiver) DO UPDATE SET child=coalesce(child,excluded.child),authorized=max(authorized,excluded.authorized)
 WHERE child IS NULL OR excluded.child IS NULL OR child=excluded.child",
 params![account,receiver.as_slice(),child,grant])?)
}

pub(in crate::wallet) fn merge(
    tx: &Transaction<'_>,
    account: i64,
    network: NetworkType,
    source: Source,
    birthday: u32,
    encoded: &str,
) -> Result<()> {
    agree(tx.execute(
        "INSERT INTO pq_watch_accounts(account_id,network,source,birthday) VALUES(?1,?2,?3,?4)
 ON CONFLICT(account_id) DO UPDATE SET birthday=min(birthday,excluded.birthday)
 WHERE network=excluded.network AND source=excluded.source",
        params![account, network_id(network), source.0.as_slice(), birthday],
    )?)?;
    tx.execute(
        "UPDATE pq_watch SET scanned_height=NULL,scanned_hash=NULL WHERE account_id=?1 AND
 (SELECT birthday FROM pq_watch_accounts WHERE account_id=?1)=?2 AND scanned_start>?2",
        params![account, birthday],
    )?;
    if let Ok((net, _, key)) = Uivk::decode(encoded) {
        if net != network {
            return Err(invalid("wrong network"));
        }
        let (rows, map) = key
            .pq_incoming()
            .ok_or_else(|| invalid("missing PQ receivers"))?;
        let pairs: BTreeMap<_, _> = map.entries().map(|(j, i)| (i as usize, j)).collect();
        for (i, row) in rows.iter().enumerate() {
            let j = pairs.get(&i).copied();
            store_receiver(tx, account, row, j, j.is_some())?;
        }
        return Ok(());
    }
    let (net, _, key) = Ufvk::decode(encoded).map_err(invalid)?;
    if net != network {
        return Err(invalid("wrong network"));
    }
    let (full, map) = key
        .pq_full(network)
        .map_err(invalid)?
        .ok_or_else(|| invalid("missing PQ viewing key"))?;
    let rows = zcash_keys::pq_viewing::receivers(&full)
        .map_err(|_| invalid("unsupported PQ policy, monitoring coverage unavailable"))?;
    let pairs: BTreeMap<_, _> = map.entries().map(|(j, i)| (i as usize, j)).collect();
    let (pattern, k, n) = match &full {
        Full::Single(_) => (0, 1, 1),
        Full::Threshold(p) => (1, p.threshold, p.lists.len()),
        Full::Unsupported { .. } => return Err(invalid("unsupported PQ viewing key")),
    };
    agree(tx.execute("UPDATE pq_watch_accounts SET pattern=?2,threshold=?3,participants=?4 WHERE account_id=?1 AND
 (pattern IS NULL OR (pattern=?2 AND threshold=?3 AND participants=?4))",params![account,pattern,k,n])?)?;
    match &full {
        Full::Single(keys) => {
            for (i, key) in keys.iter().enumerate() {
                store_key(tx, account, 0, pairs.get(&i).copied(), key)?;
            }
        }
        Full::Threshold(p) => {
            for (slot, list) in p.lists.iter().enumerate() {
                if let Some(o) = list.origin {
                    let mut origin = o.fingerprint.to_vec();
                    origin.extend(o.account.to_le_bytes());
                    origin.push(o.mode);
                    agree(tx.execute(
                        "INSERT INTO pq_watch_origins(account_id,slot,origin) VALUES(?1,?2,?3)
 ON CONFLICT(account_id,slot) DO UPDATE SET origin=excluded.origin WHERE origin=excluded.origin",
                        params![account, slot, origin],
                    )?)?;
                }
                for (i, key) in list.keys.iter().enumerate() {
                    store_key(tx, account, slot, Some(p.start + i as u32), key)?
                }
            }
        }
        Full::Unsupported { .. } => return Err(invalid("unsupported PQ viewing key")),
    }
    for (i, r) in rows.iter().enumerate() {
        let j = pairs.get(&i).copied();
        let known = match &full {
            Full::Threshold(p) => Some(p.start + i as u32),
            _ => j,
        };
        store_receiver(tx, account, r, known, j.is_some())?;
    }
    Ok(())
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Pair a new view-only account without deriving or showing any address.
    pub fn pair_pq_viewing_key(
        &mut self,
        name: &str,
        birthday: &zcash_client_backend::data_api::AccountBirthday,
        encoded: &str,
        authenticate: impl FnOnce(NetworkType, &str) -> Option<Source>,
    ) -> Result<AccountUuid> {
        use zcash_client_backend::data_api::{Account as _, AccountPurpose, AccountSource};
        use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedIncomingViewingKey};
        let source = authenticate(self.params.network_type(), encoded)
            .ok_or_else(|| invalid("unauthenticated pairing"))?;
        let key = match UnifiedFullViewingKey::decode(&self.params, encoded) {
            Ok(full) => wallet::ViewingKey::Full(Box::new(full)),
            Err(_) => wallet::ViewingKey::Incoming(Box::new(
                UnifiedIncomingViewingKey::decode(&self.params, encoded).map_err(invalid)?,
            )),
        };
        self.transactionally(|db| {
            wallet::add_account_inner(
                db.conn.0,
                db.params,
                name,
                &AccountSource::Imported {
                    purpose: AccountPurpose::ViewOnly,
                    key_source: None,
                },
                key,
                birthday,
                #[cfg(feature = "transparent-inputs")]
                &db.gap_limits,
                Some((source, encoded)),
            )
            .map(|a| a.id())
        })
    }

    /// Authenticate the exact export against trusted pairing state for this
    /// network and account. Return None from the verifier on any uncertainty.
    pub fn import_pq_viewing_update(
        &mut self,
        account: AccountUuid,
        birthday: u32,
        encoded: &str,
        authenticate: impl FnOnce(NetworkType, AccountUuid, &str) -> Option<Source>,
    ) -> Result<()> {
        let network = self.params.network_type();
        let source = authenticate(network, account, encoded)
            .ok_or_else(|| invalid("unauthenticated PQ viewing key"))?;
        self.transactionally(|db| {
            let tx = db.conn.0;
            let id = wallet::get_account_ref(tx, account)?.0;
            let start: u32 = tx.query_row(
                "SELECT birthday_height FROM accounts WHERE id=?1 AND EXISTS(SELECT 1 FROM pq_watch_accounts WHERE account_id=?1)",
                [id],
                |r| r.get(0),
            )?;
            merge(tx, id, network, source, start.min(birthday), encoded)
        })
    }
}

/// A recipient may issue only an authenticated grant for child zero.
/// Showing a previously used address requires explicit consent to public linkage.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reuse {
    /// Decline address reuse.
    Refuse,
    /// The user agreed to link subsequent payments to this receiver.
    Allow([u8; 33]),
}

fn issue_granted(tx: &Transaction<'_>, id: i64, consent: Reuse) -> Result<([u8; 33], bool)> {
    use rusqlite::OptionalExtension;
    let (receiver,issued,accepted):([u8;33],bool,bool)=tx.query_row("SELECT receiver,issued,consent FROM pq_watch WHERE account_id=?1 AND child=0 AND authorized=1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.ok_or_else(||invalid("no permission to issue PQ child zero"))?;
    if receiver[0] != 1 {
        return Err(invalid("unsupported PQ scheme"));
    }
    if issued && !accepted && consent != Reuse::Allow(receiver) {
        return Err(invalid("PQ receiver reuse requires consent"));
    }
    agree(tx.execute("UPDATE pq_watch SET issued=1,consent=max(consent,issued) WHERE account_id=?1 AND receiver=?2",params![id,receiver.as_slice()])?)?;
    Ok((receiver, issued))
}
impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Commit issuance before returning the address. Keep imported receipts out of
    /// input selection and never pair them with a previously displayed Orchard address.
    pub fn issue_imported_pq_receiver(
        &mut self,
        account: AccountUuid,
        consent: Reuse,
    ) -> Result<super::IssuedReceiver> {
        use super::{IssuedReceiver, PqTransparentBalanceStatus};
        self.transactionally(|db| {
            let tx = db.conn.0;
            let id = wallet::get_account_ref(tx, account)?.0;
            super::active_target(tx, db.params)?;
            if !matches!(
                super::discovery::balance(tx, db.params, id, 1)?,
                PqTransparentBalanceStatus::Complete(_)
            ) {
                return Ok(IssuedReceiver::SyncRequired);
            }
            let (r, reused) = issue_granted(tx, id, consent)?;
            let address = super::pq_only_address(db.params, r[1..].try_into().map_err(invalid)?);
            Ok(if reused {
                IssuedReceiver::Reused(address)
            } else {
                IssuedReceiver::Fresh(address)
            })
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use zcash_address::unified::{Ivk, Revision, Uitem, pq_viewing::Mapping};
    fn key(rows: &[[u8; 33]], pairs: &[(u32, u32)]) -> String {
        Uivk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Ivk::Unknown {
                    typecode: 4,
                    data: rows.as_flattened().to_vec(),
                }),
                Uitem::Metadata(Mapping::explicit(pairs.iter().copied())),
            ],
        )
        .unwrap()
        .encode(&NetworkType::Test)
    }
    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;CREATE TABLE accounts(id INTEGER PRIMARY KEY);INSERT INTO accounts VALUES(1);").unwrap();
        conn.execute_batch(include_str!("../init/migrations/pq_viewing.sql"))
            .unwrap();
        conn
    }
    #[test]
    fn reordered_export_preserves_permissions_and_conflict_is_atomic() {
        let a = [1; 33];
        let b = [2; 33];
        let c = [3; 33];
        for reverse in [false, true] {
            let mut conn = db();
            let mut exports = [key(&[a, b], &[(0, 0)]), key(&[b, a], &[])];
            if reverse {
                exports.reverse()
            }
            let mut apply = |s: &str, source| -> Result<()> {
                let tx = conn.transaction()?;
                merge(&tx, 1, NetworkType::Test, Source([source; 32]), 10, s)?;
                tx.commit()?;
                Ok(())
            };
            for s in exports.iter().cycle().take(4) {
                apply(s, 7).unwrap()
            }
            assert!(apply(&key(&[c, b], &[(0, 1)]), 7).is_err());
            assert!(apply(&key(&[a], &[(1, 0)]), 7).is_err());
            assert!(apply(&exports[0], 8).is_err());
            let summary: (u32, u32, u32) = conn
                .query_row(
                    "SELECT count(*),sum(authorized),count(child) FROM pq_watch",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(summary, (2, 1, 1));
        }
    }
    #[test]
    fn monitoring_can_gain_a_grant_without_resetting_receiver_use() {
        let mut db = db();
        let tx = db.transaction().unwrap();
        let r = [1; 33];
        let network = NetworkType::Test;
        merge(&tx, 1, network, Source([3; 32]), 1, &key(&[r], &[])).unwrap();
        assert!(issue_granted(&tx, 1, Reuse::Allow(r)).is_err());
        merge(&tx, 1, network, Source([3; 32]), 1, &key(&[r], &[(0, 0)])).unwrap();
        assert_eq!(issue_granted(&tx, 1, Reuse::Refuse).unwrap(), (r, false));
        tx.commit().unwrap();
        let tx = db.transaction().unwrap();
        assert!(issue_granted(&tx, 1, Reuse::Refuse).is_err());
        assert!(issue_granted(&tx, 1, Reuse::Allow([5; 33])).is_err());
        assert_eq!(issue_granted(&tx, 1, Reuse::Allow(r)).unwrap(), (r, true));
        tx.rollback().unwrap();
        let tx = db.transaction().unwrap();
        assert!(issue_granted(&tx, 1, Reuse::Refuse).is_err());
    }
    #[test]
    fn overlapping_threshold_lists_retain_keys_and_never_infer_a_grant() {
        use zcash_address::unified::Fvk;
        use zcash_protocol::zip48::{KeyList, Origin, Policy};
        let network = NetworkType::Test;
        let export = |start: u32, conflict: bool| {
            let lists: Vec<_> = (0..3u8)
                .map(|slot| {
                    [
                        [start as u8 + slot * 20; 40],
                        [start as u8 + slot * 20 + 1; 40],
                    ]
                })
                .collect();
            let policy = Policy {
                network,
                threshold: 2,
                start,
                lists: lists
                    .iter()
                    .enumerate()
                    .map(|(i, keys)| KeyList {
                        origin: Some(Origin {
                            fingerprint: [i as u8; 32],
                            account: u32::from(conflict),
                            mode: 0,
                        }),
                        keys,
                    })
                    .collect(),
            };
            let data = Full::Threshold(policy).encode().unwrap();
            Ufvk::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(Fvk::Unknown { typecode: 4, data }),
                    Uitem::Metadata(Mapping::explicit([])),
                ],
            )
            .unwrap()
            .encode(&network)
        };
        for order in [[9, 10], [10, 9]] {
            let mut db = db();
            let mut apply = |s: &str| -> Result<()> {
                let tx = db.transaction()?;
                merge(&tx, 1, network, Source([2; 32]), 7, s)?;
                tx.commit()?;
                Ok(())
            };
            for start in order {
                apply(&export(start, false)).unwrap()
            }
            assert!(apply(&export(11, true)).is_err());
            let counts:(u32,u32,u32)=db.query_row("SELECT count(*),sum(authorized),(SELECT count(*) FROM pq_watch_keys) FROM pq_watch",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
            assert_eq!(counts, (3, 0, 9));
        }
    }
}
