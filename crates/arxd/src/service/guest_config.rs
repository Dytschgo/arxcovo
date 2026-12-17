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
            && self.agents.iter().all(|s| agent_unit(s))
    }
}

/// One excluded agent unit: a bounded `.service` or `.scope` name. A logind
/// `session-*.scope` refuses: session numbers restart each boot, so a pinned one could
/// later name a real owner login and hide it as idle.
fn agent_unit(s: &str) -> bool {
    s.len() <= 128
        && (s.ends_with(".service") || s.ends_with(".scope"))
        && !(s.starts_with("session-") && s.ends_with(".scope"))
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::{Pins, agent_unit};

    fn pins(agents: &[&str]) -> Pins {
        let pin = |b: u8| format!("{b:02x}").repeat(32);
        Pins {
            binary: pin(1),
            service: pin(2),
            socket: pin(3),
            kernel: pin(4),
            initramfs: pin(5),
            resolver: pin(6),
            agents: agents.iter().map(|&a| a.to_owned()).collect(),
            cpus: "0-1".into(),
            tasks: 64,
            inodes: 10,
            external_overhead: 1 << 27,
            management: [192, 168, 20, 2].into(),
            lan: [192, 168, 30, 2].into(),
            lan6: "fd00::2".parse().unwrap(),
        }
    }

    #[test]
    fn agent_allowlist_accepts_stable_units() {
        for unit in [
            "owner-agent.service",
            "agent@1.service",
            "user@1000.service",
            "app-agent.scope",
            "run-u12.scope",
            "sessions.scope",
            "my-session-1.scope",
            "session-1.service",
        ] {
            assert!(agent_unit(unit), "{unit}");
        }
        assert!(pins(&["owner-agent.service", "app-agent.scope"]).valid());
    }

    #[test]
    fn agent_allowlist_refuses_per_boot_session_scopes() {
        for unit in [
            "session-1.scope",
            "session-c2.scope",
            "session-.scope",
            "session-owner.scope",
        ] {
            assert!(!agent_unit(unit), "{unit}");
            assert!(!pins(&["owner-agent.service", unit]).valid(), "{unit}");
        }
    }

    #[test]
    fn agent_allowlist_refuses_other_malformed_units() {
        let long = format!("{}.service", "a".repeat(121));
        for unit in [
            "agent",
            "agent.socket",
            "a/b.service",
            "a b.scope",
            long.as_str(),
        ] {
            assert!(!agent_unit(unit), "{unit}");
        }
        assert!(!pins(&["x.service"; 33]).valid());
    }
}
