//! Block (blackhole) outbound: immediately rejects connections.

use anyhow::{bail, Result};
use async_trait::async_trait;

use crate::common::{BoxPacketConn, BoxStream, TargetAddr};
use crate::outbound::Outbound;

pub struct BlockOutbound {
    tag: String,
}

impl BlockOutbound {
    pub fn new(tag: String) -> Self {
        Self { tag }
    }
}

#[async_trait]
impl Outbound for BlockOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        bail!("blocked TCP connection to {target}")
    }

    async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn> {
        bail!("blocked UDP connection to {target}")
    }
}
