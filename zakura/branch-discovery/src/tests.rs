use super::*;
use history::Candidate;
use zakura_chain::{
    block::{Block, Header},
    serialization::{ZcashDeserialize, ZcashSerialize},
    transaction::branch_proof::BranchProof,
};
use zakura_test::vectors::{CONTINUOUS_MAINNET_BLOCKS, MAINNET_BLOCKS};
use zcash_client_backend::proto::service::{BlockHeader, ConsensusBranchProof};

#[test]
fn real_mined_coinbase_and_tampering() {
    let mut checked = 0;
    for (&height, &mut_bytes) in MAINNET_BLOCKS.iter() {
        let mut bytes = mut_bytes;
        let block = Block::zcash_deserialize_bounded(&mut bytes).unwrap();
        if block.transaction_at(0).unwrap().version() < 5 {
            continue;
        }
        let parts = BranchProof::from_block(&block).unwrap();
        let point = Frontier::new(Height(height), block.hash());
        let p = ConsensusBranchProof {
            block_header: block.header().zcash_serialize_to_vec().unwrap(),
            coinbase_header: parts.coinbase_header,
            txid_component_digests: parts
                .txid_component_digests
                .into_iter()
                .map(Vec::from)
                .collect(),
            merkle_siblings: parts.merkle_siblings.into_iter().map(Vec::from).collect(),
        };
        let id = proof::verify(&p, point).unwrap();
        assert!(BranchId::try_from(id).is_ok());
        for field in 0..7 {
            let mut bad = p.clone();
            match field {
                0 => bad.coinbase_header[8] ^= 1,
                1 => bad.coinbase_header[12] ^= 1,
                2 => bad.block_header.push(0),
                3 => bad.merkle_siblings.push(vec![0; 32]),
                4 => bad.txid_component_digests[0].push(0),
                5 => bad.txid_component_digests[0][0] ^= 1,
                _ => bad.coinbase_header[4] ^= 1,
            }
            assert!(proof::verify(&bad, point).is_err());
        }
        assert!(proof::verify(&p, Frontier::new(Height(height + 1), point.hash)).is_err());
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn resume_mainnet_and_reject_corruption() {
    let anchor = Anchor::installed(Network::Mainnet, 0, None).unwrap();
    let mut rows = CONTINUOUS_MAINNET_BLOCKS
        .iter()
        .map(|(&height, &bytes)| BlockHeader {
            height: height.into(),
            header: Header::zcash_deserialize(bytes)
                .unwrap()
                .zcash_serialize_to_vec()
                .unwrap(),
        });
    let mut state = Candidate::start(&anchor, vec![rows.next().unwrap()]).unwrap();
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE verified_upgrade(anchor BLOB,slot INTEGER,payload BLOB,checksum BLOB,PRIMARY KEY(anchor,slot))").unwrap();
    let first = state.score();
    for row in rows {
        state.push(&anchor, row.header).unwrap();
        save(&db, &anchor.key, 2, &state.bytes()).unwrap();
        let resumed =
            Candidate::load(&anchor, &load(&db, &anchor.key, 2).unwrap().unwrap()).unwrap();
        assert_eq!(resumed.score(), state.score());
        assert_eq!(resumed.tip(), state.tip());
        state = resumed;
    }
    assert!(state.score() > first);
    assert!(load(&db, &anchor.key, 0).unwrap().is_none());
    db.execute("UPDATE verified_upgrade SET payload=x'00'", [])
        .unwrap();
    assert!(load(&db, &anchor.key, 2).is_err());
}

#[test]
fn known_branches_do_not_need_proof_or_header_state() {
    let db = Connection::open_in_memory().unwrap();
    let anchor = Anchor::installed(Network::Mainnet, 0, None).unwrap();
    let check = |id| {
        decide(&db, &anchor, BranchId::Nu8, id, 9, |_| {
            panic!("no evidence to read")
        })
    };
    assert_eq!(check(BranchId::Nu8.into()).unwrap(), Decision::Compiled);
    assert_eq!(check(42).unwrap(), Decision::Verify);
    assert!(check(BranchId::Nu7.into()).is_err());
    assert!(!db.table_exists(None, "verified_upgrade").unwrap());
}

#[test]
fn reusing_evidence_requires_the_same_scan_and_blocks_silent_downgrades() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE verified_upgrade(anchor BLOB,slot INTEGER,payload BLOB,checksum BLOB,PRIMARY KEY(anchor,slot))").unwrap();
    let anchor = Anchor::installed(Network::Mainnet, 0, None).unwrap();
    let mut data = 42u32.to_le_bytes().to_vec();
    data.extend(5u32.to_le_bytes());
    data.extend([7; 32]);
    save(&db, &anchor.network.genesis_hash().0, 0, &anchor.key).unwrap();
    save(&db, &anchor.key, 0, &data).unwrap();
    let check =
        |a: &Anchor, id, hash| decide(&db, a, BranchId::Nu8, id, 9, |_| Ok(Some([hash; 32])));
    assert!(matches!(check(&anchor, 42, 7), Ok(Decision::Verified(_))));
    assert!(check(&anchor, BranchId::Nu8.into(), 7).is_err());
    assert_eq!(check(&anchor, 42, 6).unwrap(), Decision::Verify);
    assert_eq!(check(&anchor, 43, 7).unwrap(), Decision::Verify);
    let mut newer = anchor.clone();
    newer.key[36] ^= 1;
    assert!(check(&newer, BranchId::Nu8.into(), 7).is_err());
    assert_eq!(check(&newer, 42, 7).unwrap(), Decision::Verify);
}

#[test]
fn altered_mainnet_work_cannot_advance_the_tip() {
    let anchor = Anchor::installed(Network::Mainnet, 0, None).unwrap();
    let mut rows = CONTINUOUS_MAINNET_BLOCKS
        .iter()
        .take(2)
        .map(|(&height, &bytes)| BlockHeader {
            height: height.into(),
            header: Header::zcash_deserialize(bytes)
                .unwrap()
                .zcash_serialize_to_vec()
                .unwrap(),
        });
    let mut chain = Candidate::start(&anchor, vec![rows.next().unwrap()]).unwrap();
    let first = chain.score();
    let valid = rows.next().unwrap().header;
    let mut harder = proof::decode(&valid).unwrap();
    harder.difficulty_threshold =
        zakura_chain::work::difficulty::CompactDifficulty::from_bytes_in_display_order(
            &0x1d00ffffu32.to_be_bytes(),
        )
        .unwrap();
    assert!(
        chain
            .push(&anchor, harder.zcash_serialize_to_vec().unwrap())
            .is_err()
    );
    assert_eq!(chain.score(), first);
    let mut changed = valid.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(chain.push(&anchor, changed).is_err());
    assert_eq!(chain.score(), first);
    chain.push(&anchor, valid).unwrap();
    assert!(chain.score() > first);
}

#[test]
fn a_replacement_fork_must_earn_its_work_with_the_expected_difficulty() {
    use zakura_chain::block::genesis::regtest_genesis_block;

    let anchor = Anchor::installed(Network::new_regtest(Default::default()), 0, None).unwrap();
    let mut child = *regtest_genesis_block().header;
    let mut incumbent = Candidate::start(
        &anchor,
        vec![BlockHeader {
            height: 0,
            header: child.zcash_serialize_to_vec().unwrap(),
        }],
    )
    .unwrap();
    child.previous_block_hash = child.hash();
    child.time += std::time::Duration::from_secs(1);
    incumbent
        .push(&anchor, child.zcash_serialize_to_vec().unwrap())
        .unwrap();
    let mut replacement = incumbent.clone().rewind(&anchor).unwrap();
    assert!(replacement.score() < incumbent.score());
    for _ in 0..2 {
        child.time += std::time::Duration::from_secs(1);
        replacement
            .push(&anchor, child.zcash_serialize_to_vec().unwrap())
            .unwrap();
        child.previous_block_hash = child.hash();
    }
    assert!(replacement.score() > incumbent.score());
    assert!(!replacement.contains(incumbent.tip()));
}
