//! Wallet proposals, proofs and live NU9 transactions.
#[path = "proposals.rs"]
mod pq_shielded;
mod regtest;
#[path = "../regtest/mod.rs"]
mod services;
