//! Recover two mined notes from SQLite, first while the recent one is in the tail,
//! then after more blocks have filled its section or PIR group.
use std::{path::Path, process::Command};

use incrementalmerkletree::frontier::Frontier;
use orchard::{
    circuit::{
        KeyCommitment, KeyCommitmentExtra, KeySwitchAuthKey, KeySwitchOrchardKey,
        KeySwitchValidityKey, LegacyLeaf, RecoveryAnchor, RecoveryPath,
        ironwood_joinsplit::JoinSplitWitness,
    },
    hardware_wallet::DeviceSecrets,
    keys::{FullViewingKey, Scope, SpendingKey},
    tree::MerkleHashOrchard,
    value::NoteValue,
};
use secrecy::SecretVec;
use zakura_pir_client::recovery_witness::{
    Leaf, Pool, TreeState, transport, update_recovery_witnesses,
};
use zakura_recovery_tree::{
    PoolSectionRoots, SectionLevel, SectionRoot, SectionRootsFile, encode_section_roots,
};
use zcash_client_backend::{
    data_api::{
        AccountBirthday, WalletWrite,
        chain::{ChainState, scan_cached_blocks},
        testing::TestCache,
    },
    proto::{
        compact_formats::CompactBlock, service::compact_tx_streamer_client::CompactTxStreamerClient,
    },
    recovery::{RecoveryHeadRead, RecoveryRoots, RecoveryTreeRead, update_recovery_trees},
};
use zcash_client_sqlite::{
    WalletDb, testing::BlockCache, util::SystemClock, wallet::init::init_wallet_db,
};
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};

use super::{NaiveTree, ORIGIN, Service};
use node::{Backend, Node};

mod compact;
#[path = "../../examples/pq_shielded_wallet/fixture.rs"]
mod fixture;
use fixture::Phase;
mod funding;
mod node;

#[tokio::test]
#[ignore = "requires Regtest, Ztreamer and optimized wallet proofs"]
async fn withdraw_switch_and_pay_remote() {
    withdraw_switch_and_pay(Backend::Remote).await;
}

#[tokio::test]
#[ignore = "requires Ztreamer with embedded Regtest and optimized wallet proofs"]
async fn withdraw_switch_and_pay_embedded() {
    withdraw_switch_and_pay(Backend::Embedded).await;
}

const WITHDRAWAL_HEIGHT: u32 = fixture::NU9_HEIGHT + 2;

async fn withdraw_switch_and_pay(backend: Backend) {
    // Check fees independently of the scanner that builds the transactions.
    const SWITCH_FEE_PER_OUTPUT: u64 = 94_000;
    const PAYMENT_FEE_PER_OUTPUT: u64 = 32_000;
    let dir = tempfile::tempdir().unwrap();
    let (node, value) = funding::fund(dir.path(), backend).await;
    let mut expected = Vec::<String>::new();
    for (phase, height, count) in [
        (Phase::WithdrawAndSwitch, WITHDRAWAL_HEIGHT, 2),
        (Phase::Pay, WITHDRAWAL_HEIGHT + 1, 1),
        (Phase::Verify, WITHDRAWAL_HEIGHT + 2, 0),
    ] {
        let name = serde_json::to_value(phase).unwrap();
        run_services(dir.path(), &node, "", height, name.as_str().unwrap());
        let (ids, mut received): (Vec<String>, Vec<(String, u64)>) =
            serde_json::from_slice(&std::fs::read(dir.path().join("transfers.json")).unwrap())
                .unwrap();
        assert_eq!(ids.len(), count);
        // Only the Orchard switch creates Ironwood notes. Both are then spent
        // together, so the payment splits its fee across the two outputs.
        let amount = if matches!(phase, Phase::Verify) {
            value - SWITCH_FEE_PER_OUTPUT - PAYMENT_FEE_PER_OUTPUT
        } else {
            value - SWITCH_FEE_PER_OUTPUT
        };
        let mut want = expected
            .into_iter()
            .flat_map(|id| [(id.clone(), amount), (id, amount)])
            .collect::<Vec<_>>();
        want.sort();
        received.sort();
        assert_eq!(received, want, "restored payments during {phase:?}");
        if count > 0 {
            node.mine(1).await;
            let block = node
                .call("getblock", serde_json::json!([(height + 1).to_string(), 1]))
                .await;
            for id in &ids {
                assert!(
                    block["tx"].as_array().unwrap().iter().any(|tx| tx == id),
                    "missing {phase:?} transfer {id}"
                );
            }
        }
        expected = ids
            .into_iter()
            .skip(usize::from(matches!(phase, Phase::WithdrawAndSwitch)))
            .collect();
    }
}

const NETWORK: &str = "Regtest";
const POOL: Pool = Pool::Ironwood;
// Public Regtest fixture, shared with the pq_shielded_wallet example.
const SEED: [u8; 32] = [7; 32];

#[tokio::test]
#[ignore = "requires ZAKURAD and optimized proof generation"]
async fn compact_paths_prove_ironwood_joinsplit() {
    recover(Mode::Compact).await;
}

#[tokio::test]
#[ignore = "requires ZAKURAD, two groups of mined notes and optimized proof generation"]
async fn private_paths_prove_ironwood_joinsplit() {
    recover(Mode::Private).await;
}

#[tokio::test]
#[ignore = "requires ZAKURAD, Ztreamer, wallet-pir and the pq_shielded_wallet example"]
async fn compact_and_private_paths_agree_remote() {
    recover(Mode::Live(Backend::Remote)).await;
}

#[tokio::test]
#[ignore = "requires embedded Ztreamer, wallet-pir and the pq_shielded_wallet example"]
async fn compact_and_private_paths_agree_embedded() {
    recover(Mode::Live(Backend::Embedded)).await;
}

#[derive(Clone, Copy)]
enum Mode {
    Compact,
    Private,
    Live(Backend),
}

fn network() -> LocalNetwork {
    let first = Some(BlockHeight::from_u32(1));
    LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: first,
        nu6_1: first,
        nu6_2: first,
        nu6_3: first,
        nu7: None,
        nu8: None,
        nu9: None,
    }
}

// The node has not finalized these recent blocks. Build the file independently
// from the first four rewards and authenticate it against the node's RPC.
fn published(leaves: &[Leaf], level: SectionLevel, trusted: TreeState) -> RecoveryRoots {
    let root = NaiveTree::new(&leaves[..4]).0[usize::from(level.get())][0];
    let entry = PoolSectionRoots {
        pool: POOL,
        tree: trusted,
        sections: vec![SectionRoot {
            root,
            end_height: 4,
        }],
    };
    let bytes = encode_section_roots(NETWORK, level, &[entry]).unwrap();
    let file = SectionRootsFile::parse(&bytes, NETWORK, level).unwrap();
    RecoveryRoots::check(&file, POOL, trusted).unwrap()
}

type Siblings = Vec<Option<[u8; 32]>>;

fn checked_siblings(
    path: Option<zcash_client_backend::recovery::RecoveryPath>,
    position: u32,
) -> Siblings {
    let path = path.expect("the wallet has a path for the mined note");
    assert_eq!(path.path().position(), position);
    path.path().siblings().to_vec()
}

async fn recover(mode: Mode) {
    let dir = tempfile::tempdir().unwrap();
    let network = network();
    let key = SpendingKey::from_zip32_seed(&SEED, 1, zip32::AccountId::ZERO).unwrap();
    let receiver = FullViewingKey::from(&key).address_at(0u32, Scope::External);
    let backend = match mode {
        Mode::Live(backend) => backend,
        Mode::Compact | Mode::Private => Backend::Remote,
    };
    let node = Node::start(dir.path(), receiver, None, backend).await;
    let group = match mode {
        Mode::Compact => 4,
        Mode::Private | Mode::Live(_) => 256,
    };
    let first = group + 2;
    node.mine(first).await;
    let genesis = node.block(&network, 1).await.prev_hash();
    let mut prior = ChainState::empty(0.into(), genesis);
    let path = dir.path().join("wallet.sqlite");
    let open = || WalletDb::for_path(&path, network, SystemClock, rand_10::rng()).unwrap();
    let mut db = open();
    init_wallet_db(&mut db, None).unwrap();
    let birthday = AccountBirthday::from_parts(prior.clone(), None);
    let (account, usk) = db
        .create_account("miner", &SecretVec::new(SEED.to_vec()), &birthday, None)
        .unwrap();
    drop(db);

    let mut cache = BlockCache::new();
    let mut blocks = vec![];
    let mut leaves = vec![];
    let mut frontier = Frontier::empty();
    let level = SectionLevel::new(2).unwrap();
    let positions = [1, first - 1];
    let mut proofs = vec![];
    for height in [first, first + group] {
        if height != first {
            node.mine(group).await;
        }
        let start = prior.block_height() + 1;
        for h in u32::from(start)..=height {
            let block = node.block(&network, h).await;
            let action = &block.vtx[0].ironwood_actions[0];
            assert!(
                frontier.append(
                    MerkleHashOrchard::from_bytes(&action.cmx().unwrap().to_bytes()).unwrap()
                )
            );
            leaves.push(Leaf::ironwood(
                action.cmx.as_slice().try_into().unwrap(),
                action.nullifier.as_slice().try_into().unwrap(),
            ));
            cache.insert(&block);
            blocks.push(block);
        }
        let trusted = node.trusted(height).await;
        assert_eq!(trusted.notes, u64::from(height));
        let tip = blocks.last().unwrap();
        assert_eq!(tip.hash().0, trusted.block_hash);
        let expected = NaiveTree::new(&leaves);
        assert_eq!(expected.root(), trusted.root);
        let mut db = open();
        db.update_chain_tip(height.into()).unwrap();
        let summary = scan_cached_blocks(
            &network,
            cache.block_source(),
            &mut db,
            start,
            &prior,
            (height + 1 - u32::from(start)) as usize,
        )
        .unwrap();
        assert_eq!(
            summary.scanned_range().end,
            BlockHeight::from_u32(height) + 1
        );
        prior = ChainState::new(
            height.into(),
            tip.hash(),
            Frontier::empty(),
            Frontier::empty(),
            frontier.clone(),
        );

        let siblings = match mode {
            Mode::Compact => {
                let roots = if height == first {
                    published(&leaves, level, node.trusted(4).await)
                } else {
                    RecoveryRoots::stored(POOL, level)
                };
                let mut client =
                    CompactTxStreamerClient::new(compact::Blocks(blocks.clone().into()));
                update_recovery_trees(&mut client, &network, &mut db, &[roots.trust(trusted)])
                    .await
                    .unwrap();
                drop(db);
                let paths = open()
                    .get_recovery_paths(level, POOL, &positions, &trusted)
                    .unwrap();
                let mut paths = paths.into_iter();
                assert_eq!(paths.len(), positions.len());
                positions.map(|pos| checked_siblings(paths.next().unwrap(), pos))
            }
            Mode::Private => {
                let server =
                    Service::on_network(NETWORK, &leaves, &leaves, height, trusted.block_hash);
                let head = transport::head(ORIGIN, &server, NETWORK, POOL)
                    .await
                    .unwrap();
                update_recovery_witnesses(ORIGIN, &server, NETWORK, &mut db, &head, &trusted)
                    .await
                    .unwrap();
                assert_eq!(
                    server.requests(),
                    super::ONE_GROUP,
                    "only the newly filled group needs a query"
                );
                drop(db);
                let db = open();
                positions.map(|pos| {
                    checked_siblings(db.get_recovery_path_at_head(pos, &trusted).unwrap(), pos)
                })
            }
            Mode::Live(_) => {
                drop(db);
                let all = check_services(dir.path(), &node, &blocks, &trusted, &expected);
                positions.map(|p| all[p as usize].clone())
            }
        };
        let notes = open()
            .get_unspent_ironwood_notes_at_historical_height(account, height.into())
            .unwrap();
        assert_eq!(notes.len(), height as usize);
        let inputs: [_; 2] = std::array::from_fn(|i| {
            let position = positions[i];
            assert_eq!(siblings[i], expected.siblings(position));
            let note = *notes
                .iter()
                .find(|n| u64::from(n.note_commitment_tree_position()) == u64::from(position))
                .unwrap()
                .note();
            let path = RecoveryPath::new(
                position,
                LegacyLeaf::from(&note),
                siblings[i].as_slice().try_into().unwrap(),
            )
            .unwrap();
            assert_eq!(path.root().to_bytes(), trusted.root);
            (
                (note, path),
                (receiver, NoteValue::from_raw(note.value().inner() - 1)),
            )
        });
        let outputs = inputs.each_ref().map(|(_, output)| *output);
        let fvk = FullViewingKey::from(usk.orchard());
        let inputs = std::array::from_fn(|i| {
            inputs
                .get(i)
                .map(|(input, _)| input.clone())
                .unwrap_or_else(|| {
                    JoinSplitWitness::<10, 2>::dummy_input(&fvk, &mut rand_10::rng())
                })
        });
        let witness = JoinSplitWitness::<10, 2>::new(
            fvk,
            RecoveryAnchor::from_bytes(trusted.root),
            inputs,
            outputs,
            rand_10::rng(),
        )
        .unwrap();
        assert_eq!(witness.value_balance(), 2);
        proofs.push(witness);
        if matches!(mode, Mode::Live(_)) {
            break;
        }
    }
    drop(node);
    let key = KeySwitchValidityKey::new().unwrap();
    let auth = KeySwitchAuthKey::new().unwrap();
    let orchard = KeySwitchOrchardKey::new().unwrap();
    let sighash = [0x5a; 32];
    for witness in proofs {
        let extra = KeyCommitmentExtra::for_key_switch(&witness.nullifiers()[0]);
        let trapdoor = DeviceSecrets::derive(usk.orchard())
            .trapdoor_secret
            .trapdoor(&extra);
        let commitment =
            KeyCommitment::derive(&FullViewingKey::from(usk.orchard()), &extra, &trapdoor);
        let approval = auth
            .prove(usk.orchard(), &extra, &trapdoor, &sighash)
            .unwrap();
        let proof = key.prove(&witness, &extra, &trapdoor, sighash).unwrap();
        assert!(key.verify(
            &auth,
            &orchard,
            &commitment,
            approval.as_bytes(),
            &[(&witness.instance(sighash), &proof)],
            &[]
        ));
    }
}

fn run_services(dir: &Path, node: &Node, genesis: &str, height: u32, phase: &str) {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/recovery_witness/regtest/services.py");
    let status = Command::new("python3")
        .arg(script)
        .args([&node.url, genesis, &height.to_string(), phase])
        .args(node.embedded_grpc.map(|port| port.to_string()))
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "live Regtest service check failed at height {height}"
    );
}

fn check_services(
    dir: &Path,
    node: &Node,
    blocks: &[CompactBlock],
    trusted: &TreeState,
    expected: &NaiveTree,
) -> Vec<Siblings> {
    run_services(
        dir,
        node,
        &hex::encode(blocks[0].prev_hash().0),
        trusted.height,
        "",
    );
    let indexed: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(dir.join("compact.json")).unwrap()).unwrap();
    assert_eq!(indexed.len(), blocks.len());
    for (found, block) in indexed.iter().zip(blocks) {
        let a = &block.vtx[0].ironwood_actions[0];
        assert_eq!(
            *found,
            serde_json::json!([
                block.height,
                hex::encode(&block.hash),
                [[
                    hex::encode(&a.nullifier),
                    hex::encode(&a.cmx),
                    hex::encode(&a.ephemeral_key),
                    hex::encode(&a.ciphertext)
                ]]
            ])
        );
    }
    let mut restored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("wallet.json")).unwrap()).unwrap();
    let positions: Vec<u32> = serde_json::from_value(restored["positions"].take()).unwrap();
    let paths: Vec<Siblings> = serde_json::from_value(restored["siblings"].take()).unwrap();
    assert_eq!(positions, (0..trusted.height).collect::<Vec<_>>());
    assert_eq!(paths.len(), positions.len());
    for (position, path) in positions.into_iter().zip(&paths) {
        assert_eq!(*path, expected.siblings(position));
    }
    paths
}
