//! The node and the isolated scanner must activate each upgrade at the same block.
pub const NU6_3_HEIGHT: u32 = 110;
pub const NU7_HEIGHT: u32 = 112;
pub const NU8_HEIGHT: u32 = 114;
pub const NU9_HEIGHT: u32 = 120;

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    WithdrawAndSwitch,
    Pay,
    Verify,
}
