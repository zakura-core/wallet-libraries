//! Contracts shared by independently compiled PIR roles.
#[cfg(any(feature = "transparent", feature = "receiver"))]
pub mod directory;
#[cfg(feature = "discovery")]
pub mod discovery;
#[cfg(feature = "enhance")]
pub mod enhance;
#[cfg(feature = "native")]
pub mod native;
#[cfg(feature = "receiver")]
pub mod receiver;
#[cfg(feature = "recovery-witness")]
pub mod recovery_witness;
#[cfg(feature = "status")]
pub mod status;
#[cfg(feature = "transparent")]
pub mod transparent;

#[cfg(feature = "http-endpoint")]
pub mod endpoint;
