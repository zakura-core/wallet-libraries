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
        run_services(dir.path(), &node, "", height, Some(phase));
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
