//! Private recovery witness lookups: the rows of full note groups, fetched with PIR.
//!
//! A recovery witness is a note's Merkle path in its pool's rehashed note tree. A wallet that
//! needs one first downloads the public head of that tree and compares its height, block hash,
//! note count and root with what it knows from its own chain source. Only a head that passes
//! that comparison may be used to plan queries or check rows: the server chose every byte of it.
//!
//! Notes in the unfinished last group get their path from the head alone. For a note in a full
//! group whose stored siblings no longer fit the head, the wallet needs the group's row: it
//! opens a [`Client`] for the table the head names, calls [`Client::prepare`] for all such groups at
//! once, sends every query of the plan, and checks each returned row with
//! [`CheckedGroup::siblings`] before storing what it returns.
//!
//! An Ironwood tree has one table. Sapling and Orchard trees are larger, so their rows are
//! [`Split`] over several. One query then selects the same row of every table, and the answer
//! holds all of these rows, so the server does not learn which table the wallet needed.
//!
//! # What the server sees
//!
//! Each query is encrypted over every row of the table, so the server cannot tell which row
//! it selects, and a plan mixes the wanted groups with uniformly random cover rows of the same
//! table, sent in random order. The server still sees how many queries a plan has (a power of
//! two, default minimum one), when they arrive, the address they come from, and which table they are
//! for. A wallet that wants groups from several heads' tables, or repeats a plan, makes that
//! visible too. With the default minimum, one or two queries reveal the exact number of
//! distinct groups in a nonempty plan.
//!
//! Every answer, including a cover, must reach the checked head's group or section root.
//! A bad answer fails the entire batch. The server still sees retries and can give each
//! wallet a distinct table ID, which the wallet cannot independently derive without all rows.
//!
//! Every query of a plan is sent and answered before any answer is read: [`Batch::finish`]
//! takes all responses at once. A wallet must not stop or resend part of a plan because of
//! what an earlier answer held; a transport error ends the whole plan.
pub use zakura_pir_protocol::recovery_witness::*;
mod client;
mod plan;
pub mod transport;
#[cfg(feature = "recovery-witness-wallet")]
mod wallet;
#[cfg(all(feature = "recovery-witness-wallet", feature = "lightwalletd"))]
pub mod ztreamer;

pub use client::Client;
pub use plan::Batch;
#[cfg(feature = "recovery-witness-wallet")]
pub use wallet::{
    UpdateError, update_frozen_recovery_paths, update_recovery_witnesses,
    update_recovery_witnesses_with_min_queries,
};
