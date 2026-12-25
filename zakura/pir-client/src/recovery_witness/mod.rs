//! Private recovery witness lookups: the rows of full note groups, fetched with PIR from one table.
//!
//! A recovery witness is a note's Merkle path in its pool's rehashed note tree. A wallet that
//! needs one first downloads the public head of that tree and compares its height, block hash,
//! note count and root with what it knows from its own chain source. Only a head that passes
//! that comparison may be used to plan queries or check rows: the server chose every byte of it.
//!
//! Notes in the unfinished last group get their path from the head alone. For a note in a full
//! group whose stored siblings no longer fit the head, the wallet needs the group's row: it
//! opens a [`Client`] for the table the head names, makes a [`Plan`] for all such groups at
//! once, sends every query of the plan, and checks each returned row with
//! [`CheckedHead::check_row`] before storing what it returns.
//!
//! # What the server sees
//!
//! Each query is encrypted over every row of the table, so the server cannot tell which row
//! it selects, and a plan mixes the wanted groups with uniformly random cover rows of the same
//! table, sent in random order. The server still sees how many queries a plan has (a power of
//! two, at least 4), when they arrive, the address they come from, and which table they are
//! for. A wallet that wants groups from several heads' tables, or repeats a plan, makes that
//! visible too. The plan's size reveals roughly how many groups a wallet needs, to within a
//! factor of two.
//!
//! This assumes an honest server. A dishonest one can serve wrong rows and see whether the
//! wallet asks again, or give each wallet a head with its own table ID, which a wallet cannot
//! check without the rows. It cannot get a wrong row accepted: [`CheckedHead::check_row`] ties every
//! row to the root the wallet trusts.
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

pub use client::Client;
pub use plan::{Batch, MIN_QUERIES, Plan};
#[cfg(feature = "recovery-witness-wallet")]
pub use wallet::{UpdateError, update_recovery_witnesses};
