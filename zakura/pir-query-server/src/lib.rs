//! query-server operations, independent of wallet clients.
#[cfg(any(feature = "receiver", feature = "recovery-witness"))]
mod byte_table;
pub mod native;
#[cfg(feature = "recovery-witness")]
pub mod recovery_witness;
#[cfg(feature = "enhance")]
pub mod enhance {
    pub use crate::native;
    pub use zakura_pir_protocol::enhance::*;
}
#[cfg(feature = "receiver")]
pub mod receiver;
#[cfg(feature = "status")]
pub mod status {
    pub use crate::native;
    pub use zakura_pir_protocol::status::*;
}
#[cfg(feature = "transparent")]
pub mod transparent;
