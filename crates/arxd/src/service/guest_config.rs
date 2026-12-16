//! E1 is pinned independently of the three-entry release manifest.
#![forbid(unsafe_code)]

use serde::Deserialize;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    pub(crate) binary: String,
    pub(crate) service: String,
    pub(crate) socket: String,
    pub(crate) kernel: String,
    pub(crate) initramfs: String,
    pub(crate) resolver: String,
    pub(crate) agents: Vec<String>,
    pub(crate) cpus: String,
    pub(crate) tasks: u64,
    pub(crate) inodes: u64,
    pub(crate) external_overhead: u64,
    pub(crate) management: Ipv4Addr,
    pub(crate) lan: Ipv4Addr,
    pub(crate) lan6: Ipv6Addr,
}

impl Pins {
    pub(crate) fn valid(&self) -> bool {
        let valid4 = |ip: Ipv4Addr| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.octets()[..3] != [10, 0, 2]
        };
        [
            &self.binary,
            &self.service,
            &self.socket,
            &self.kernel,
            &self.initramfs,
            &self.resolver,
        ]
        .iter()
        .all(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && s.bytes().any(|b| b != b'0')
        }) && valid4(self.management)
            && valid4(self.lan)
            && self.management != self.lan
            && !self.lan6.is_loopback()
            && !self.lan6.is_unspecified()
            && !self.lan6.is_multicast()
            && self.lan6.to_ipv4_mapped().is_none()
            && self.tasks > 0
            && self.inodes > 0
            && !self.cpus.is_empty()
            && self.cpus.len() <= 256
            && self.agents.len() <= 32
            && self.agents.iter().all(|s| {
                s.len() <= 128
                    && (s.ends_with(".service") || s.ends_with(".scope"))
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b))
            })
    }
}
