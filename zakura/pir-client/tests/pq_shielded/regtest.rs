//! Submit transactions on a fresh chain and verify the restored notes.
use crate::services::{
    Backend, Node,
    fixture::{self, Phase},
    run_services,
};

mod funding;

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
    // Check fees and change independently of the scanner that builds the transactions.
    const SWITCH_FEE_PER_OUTPUT: u64 = 94_000;
    const TWO_NOTE_PAYMENT_FEE: u64 = 64_000;
    const FIVE_NOTE_PAYMENT_FEE: u64 = 80_000;
    let dir = tempfile::tempdir().unwrap();
    let (node, value) = funding::fund(dir.path(), backend).await;
    let switched = value - SWITCH_FEE_PER_OUTPUT;
    let split = switched - TWO_NOTE_PAYMENT_FEE;
    let half = split / 2;
    let paid = 3 * half;
    let change = 2 * split - FIVE_NOTE_PAYMENT_FEE - paid;
    let mut expected = vec![];
    // The Ironwood notes that each transaction of a phase makes. A withdrawal makes none.
    for (phase, height, made) in [
        (
            Phase::WithdrawAndSwitch,
            WITHDRAWAL_HEIGHT,
            vec![vec![], vec![switched; 2]],
        ),
        (
            Phase::Split,
            WITHDRAWAL_HEIGHT + 1,
            vec![vec![half, split - half]; 2],
        ),
        (Phase::Pay, WITHDRAWAL_HEIGHT + 2, vec![vec![paid, change]]),
        (Phase::Verify, WITHDRAWAL_HEIGHT + 3, vec![]),
    ] {
        run_services(dir.path(), &node, "", height, Some(phase));
        let (ids, mut received): (Vec<String>, Vec<(String, u64)>) =
            serde_json::from_slice(&std::fs::read(dir.path().join("transfers.json")).unwrap())
                .unwrap();
        assert_eq!(ids.len(), made.len());
        expected.sort();
        received.sort();
        assert_eq!(received, expected, "restored payments during {phase:?}");
        if !ids.is_empty() {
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
        expected = (ids.into_iter().zip(made))
            .flat_map(|(id, values)| values.into_iter().map(move |value| (id.clone(), value)))
            .collect();
    }
}
