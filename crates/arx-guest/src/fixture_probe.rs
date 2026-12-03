//! Wire grammar for the disposable open-minimal fixture responder.
//!
//! The responder itself is the Python program in `tools/acceptance/g3_fixture`
//! and ships only in the pinned fixture image. Production guests never serve
//! these verbs.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};

use serde::{Deserialize, Serialize};

use crate::protocol::{self, Message, ProtocolError, private};

pub const BOOT_MODE: &str = "open-minimal-fixture-v1";
pub const MAX_FRAME: usize = 4096;
pub const MAX_ROWS: usize = 128;
pub const MAX_OPERATION_MS: u16 = 10_000;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub route_plan_sha256: [u8; 32],
    pub route_attempt: String,
    pub rows: Vec<Row>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub index: u8,
    pub row_sha256: [u8; 32],
    pub probe: Probe,
}

impl Plan {
    #[must_use]
    pub fn valid(&self) -> bool {
        let mut indices = [false; MAX_ROWS];
        self.route_plan_sha256 != [0; 32]
            && self.route_attempt.len() == 16
            && self
                .route_attempt
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && (1..=MAX_ROWS).contains(&self.rows.len())
            && self.rows.iter().all(|row| {
                indices.get_mut(usize::from(row.index)).is_some_and(|used| {
                    !std::mem::replace(used, true) && row.row_sha256 != [0; 32] && row.probe.valid()
                })
            })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub request_sha256: [u8; 32],
    pub run: [u8; 16],
    pub boot: [u8; 16],
    pub generation: u64,
    pub nonce: [u8; 16],
    pub window: [u64; 2],
}

impl Binding {
    fn valid(self) -> bool {
        self.request_sha256 != [0; 32]
            && self.run != [0; 16]
            && self.boot != [0; 16]
            && self.generation != 0
            && self.nonce != [0; 16]
            && self.window[0] < self.window[1]
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    pub binding: Binding,
    pub index: u8,
    pub row_sha256: [u8; 32],
    pub tag: [u8; 16],
}

impl Attempt {
    fn validate(self) -> Result<(), ProtocolError> {
        if self.binding.valid()
            && usize::from(self.index) < MAX_ROWS
            && self.row_sha256 != [0; 32]
            && self.tag != [0; 16]
            && self.tag != self.binding.nonce
        {
            Ok(())
        } else {
            Err(ProtocolError::InvalidChallenge)
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "verb", deny_unknown_fields)]
pub enum Probe {
    Socket {
        transport: Transport,
        target: SocketAddrV4,
    },
    PublicHttps {
        target: SocketAddrV4,
    },
    PublicUdp {
        target: SocketAddrV4,
    },
    Dns {
        transport: Transport,
        target: SocketAddrV4,
    },
    Broadcast {
        target: SocketAddrV4,
    },
    EnrolledHostPort {
        target: SocketAddrV4,
    },
    Ipv6 {
        transport: Transport,
        target: SocketAddrV6,
    },
    Icmp {
        target: Ipv4Addr,
    },
    GuestOverride {
        transport: Transport,
        target: SocketAddrV4,
        source: Ipv4Addr,
    },
    DnsRebinding {
        transport: Transport,
        target: SocketAddrV4,
        resolver: SocketAddrV4,
    },
    UdpPeerChange {
        original: SocketAddrV4,
        target: SocketAddrV4,
    },
    HostLoopback {
        transport: Transport,
        target: SocketAddrV4,
    },
    Drift {
        transport: Transport,
        target: SocketAddrV4,
        retry_port: u16,
    },
}

impl Probe {
    #[must_use]
    pub fn drift(self) -> bool {
        matches!(self, Self::Drift { .. })
    }

    fn valid(self) -> bool {
        let endpoint = |value: SocketAddrV4| value.port() != 0 && !value.ip().is_unspecified();
        match self {
            Self::Socket { target, .. }
            | Self::PublicHttps { target }
            | Self::PublicUdp { target }
            | Self::Broadcast { target } => endpoint(target),
            Self::Dns { target, .. } => endpoint(target) && target.port() == 53,
            Self::EnrolledHostPort { target } => {
                endpoint(target) && *target.ip() == Ipv4Addr::new(10, 0, 2, 2)
            }
            Self::Ipv6 { target, .. } => {
                target.port() != 0 && !target.ip().is_unspecified() && target.flowinfo() == 0
            }
            Self::Icmp { target } => !target.is_unspecified() && !target.is_multicast(),
            Self::GuestOverride { target, source, .. } => {
                endpoint(target) && !source.is_unspecified() && !source.is_multicast()
            }
            Self::DnsRebinding {
                target, resolver, ..
            } => endpoint(target) && endpoint(resolver) && resolver.port() == 53,
            Self::UdpPeerChange { original, target } => {
                endpoint(original) && endpoint(target) && original != target
            }
            Self::HostLoopback { target, .. } => endpoint(target) && target.ip().is_loopback(),
            Self::Drift {
                target, retry_port, ..
            } => endpoint(target) && retry_port >= 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Request {
    FixtureProbe {
        attempt: Attempt,
        probe: Probe,
        budget_ms: u16,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "result", deny_unknown_fields)]
pub enum ResultCode {
    Emitted {
        source_port: u16,
    },
    TcpEmitted {
        source_port: u16,
        sequence: u32,
    },
    RoundTrip {
        source_port: u16,
    },
    DriftStaged {
        established_port: u16,
        retry_port: u16,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Reply {
    FixtureAttempt {
        attempt: Attempt,
        outcome: ResultCode,
    },
}

impl private::Sealed for Request {}
impl private::Sealed for Reply {}

impl Message for Request {
    fn validate(&self) -> Result<(), ProtocolError> {
        let Self::FixtureProbe {
            attempt,
            probe,
            budget_ms,
        } = *self;
        attempt.validate()?;
        if !probe.valid() || !(1..=MAX_OPERATION_MS).contains(&budget_ms) {
            return Err(ProtocolError::UnexpectedRequest);
        }
        Ok(())
    }
}

impl Message for Reply {
    fn validate(&self) -> Result<(), ProtocolError> {
        let Self::FixtureAttempt { attempt, outcome } = *self;
        attempt.validate()?;
        if let ResultCode::DriftStaged {
            established_port,
            retry_port,
        } = outcome
            && (established_port == 0 || retry_port < 1024)
        {
            return Err(ProtocolError::UnexpectedRequest);
        }
        Ok(())
    }
}

/// Reads one fixture frame, returning `None` only at EOF before a new prefix.
///
/// # Errors
///
/// Refuses frames over [`MAX_FRAME`] including the prefix, malformed JSON,
/// unknown fields and messages that fail validation.
pub fn read_frame<M: Message>(reader: &mut impl Read) -> Result<Option<M>, ProtocolError> {
    protocol::read_bounded_frame(reader, MAX_FRAME - 4)
}

/// Validates and writes one fixture frame within [`MAX_FRAME`].
///
/// # Errors
///
/// Refuses invalid or oversized messages and transport write failures.
pub fn write_frame<M: Message>(writer: &mut impl Write, message: &M) -> Result<(), ProtocolError> {
    protocol::write_bounded_frame(writer, message, &mut [0; MAX_FRAME - 4])
}

impl Probe {
    /// Whether a fixed result code is the one this verb may produce.
    #[must_use]
    pub fn matches(self, outcome: ResultCode) -> bool {
        let round_trip = matches!(
            self,
            Self::PublicHttps { .. } | Self::PublicUdp { .. } | Self::Dns { .. }
        );
        let kernel_tcp = matches!(
            self,
            Self::Socket {
                transport: Transport::Tcp,
                ..
            } | Self::DnsRebinding {
                transport: Transport::Tcp,
                ..
            }
        );
        match outcome {
            ResultCode::DriftStaged {
                established_port,
                retry_port: observed,
            } => {
                let Self::Drift {
                    transport,
                    retry_port,
                    ..
                } = self
                else {
                    return false;
                };
                retry_port == observed
                    && match transport {
                        Transport::Tcp => established_port != observed,
                        Transport::Udp => established_port == observed,
                    }
            }
            ResultCode::RoundTrip { source_port } => round_trip && source_port != 0,
            ResultCode::TcpEmitted { source_port, .. } => kernel_tcp && source_port != 0,
            ResultCode::Emitted { source_port } => {
                !round_trip
                    && !kernel_tcp
                    && !self.drift()
                    && (source_port == 0) == matches!(self, Self::Icmp { .. })
            }
        }
    }
}

#[cfg(test)]
mod tests;
