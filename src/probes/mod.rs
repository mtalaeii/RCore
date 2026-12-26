//! Individual tests. Each probe prints live progress and returns its stats.

pub mod icmp;
pub mod real_delay;
pub mod stats;
pub mod tcping;
pub mod websocket;

pub use stats::Stats;
