//! A second wallet for the experimental hybrid note delivery of `docs/hybrid-delivery.md`, written
//! from that document alone. It shares no hybrid code with any other wallet: its ML-KEM comes from
//! the RustCrypto `ml-kem` crate, and it has its own Kemeleon, keys, addresses, encryption, tags
//! and scanning. Building, proving and storing transactions is ordinary wallet code.
//!
//! **For test networks only.** It keeps everything in memory and does not handle a reorganization.
//!
//! [`MiniWallet`] is the wallet. To drive it:
//!
//! 1. Restore it with [`MiniWallet::new`], and hand its [`MiniWallet::address`] to a payer.
//! 2. For each new block, fetch the full transactions that it needs and call [`MiniWallet::scan`].
//!    A full scan needs every transaction with Ironwood outputs. A tag scan needs those with a tag
//!    that it [`wants`](MiniWallet::wants) or a nullifier that it [`owns`](MiniWallet::owns).
//!    Both answers can change with each block, so ask again after each.
//! 3. To [`pay`](MiniWallet::pay), scan up to the tip, store an Ironwood recovery tree through
//!    [`db_mut`](MiniWallet::db_mut), and broadcast the transaction that it returns. The next
//!    payment has to wait until that one is mined or expires.
//!
//! The modules below it are public so that tests can check each formula.
pub mod delivery;
pub mod hash;
pub mod kem;
pub mod keys;
pub mod scan;
pub mod tags;
mod wallet;

pub use scan::{Kind, Scan};
pub use tags::TagUse;
pub use wallet::{Block, Counters, Db, MiniWallet, Payment};

/// Why the wallet refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The request or the blocks are not acceptable.
    Invalid(&'static str),
    /// The shared wallet code failed.
    Wallet(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(why) => f.write_str(why),
            Self::Wallet(why) => write!(f, "Wallet error: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// The result of a call to this crate.
pub type Result<T> = std::result::Result<T, Error>;
