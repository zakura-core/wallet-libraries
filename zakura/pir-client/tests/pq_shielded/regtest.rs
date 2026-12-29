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
    const THREE_PROOF_SWITCH_FEE: u64 = 256_000;
    const TWO_PROOF_SWITCH_FEE: u64 = 188_000;
    const TWO_NOTE_PAYMENT_FEE: u64 = 64_000;
    const FIVE_NOTE_PAYMENT_FEE: u64 = 80_000;
    let dir = tempfile::tempdir().unwrap();
    let (node, value) = funding::fund(dir.path(), backend).await;
    // The first key switch takes twenty of the notes, and the second takes the last.
    let switched = [
        20 * value - THREE_PROOF_SWITCH_FEE,
        value - TWO_PROOF_SWITCH_FEE,
    ];
    let split = switched.map(|note| note - TWO_NOTE_PAYMENT_FEE);
    let half = split[1] / 2;
    let kept = split.map(|note| note - half);
    // Without the smallest of the four notes the others don't cover this.
    let change = half / 2;
    let paid = split[0] + split[1] - FIVE_NOTE_PAYMENT_FEE - change;
    let mut expected = vec![];
    // The Ironwood notes that each transaction of a phase makes. A withdrawal makes none.
    for (phase, height, made) in [
        (
            Phase::WithdrawAndSwitch,
            WITHDRAWAL_HEIGHT,
            vec![vec![], vec![switched[0]], vec![switched[1]]],
        ),
        (
            Phase::Split,
            WITHDRAWAL_HEIGHT + 1,
            vec![vec![half, kept[0]], vec![half, kept[1]]],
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
