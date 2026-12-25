//! Contracts shared by independently compiled PIR roles.
#[cfg(any(feature = "transparent", feature = "receiver"))]
pub mod directory;
#[cfg(feature = "enhance")]
pub mod enhance;
#[cfg(feature = "native")]
pub mod native;
#[cfg(feature = "note-paths")]
pub mod note_paths;
#[cfg(feature = "receiver")]
pub mod receiver;
#[cfg(feature = "status")]
pub mod status;
#[cfg(feature = "transparent")]
pub mod transparent;

#[cfg(feature = "http-endpoint")]
pub mod endpoint;
